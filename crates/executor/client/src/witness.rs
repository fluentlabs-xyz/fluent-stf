//! Versioned raw-code STF witness. Legacy ClientExecutorInput serde is unchanged.
use crate::io::{block_rlp::BlockRlp, ClientExecutorInput};
use alloy_consensus::{Block, Header};
use alloy_primitives::Bytes;
use bincode::Options;
use fluentbase_verified_runtime::{verified_code::with_verified_codes, VerifiedCode};
pub use reth_ethereum_primitives::EthPrimitives;
use reth_primitives_traits::NodePrimitives;
use revm::state::Bytecode;
use rsp_mpt::EthereumState;
use serde::{Deserialize, Serialize};
use serde_with::serde_as;

pub const MAGIC: &[u8; 8] = b"FSTFWIT\0";
pub const VERSION: u8 = 1;
pub const MAX_WITNESS_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_CODE_BYTES: usize = fluentbase_types::RWASM_MAX_CODE_SIZE;
pub const MAX_CODES: usize = 4096;
fn error(message: impl core::fmt::Display) -> Box<bincode::ErrorKind> {
    Box::new(bincode::ErrorKind::Custom(message.to_string()))
}
fn options() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
        .with_limit(MAX_WITNESS_BYTES)
}
#[derive(Serialize)]
struct RawCode(Bytes);
impl<'de> Deserialize<'de> for RawCode {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = RawCode;
            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("bounded raw code")
            }
            fn visit_bytes<E: serde::de::Error>(self, bytes: &[u8]) -> Result<Self::Value, E> {
                if bytes.len() > MAX_CODE_BYTES {
                    return Err(E::custom("code witness capacity exceeded"));
                }
                Ok(RawCode(Bytes::copy_from_slice(bytes)))
            }
        }
        d.deserialize_bytes(Visitor)
    }
}
fn codes<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<RawCode>, D::Error> {
    struct Visitor;
    impl<'de> serde::de::Visitor<'de> for Visitor {
        type Value = Vec<RawCode>;
        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("bounded code catalogue")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            use serde::de::Error;
            if seq.size_hint().is_some_and(|n| n > MAX_CODES) {
                return Err(A::Error::custom("too many code witnesses"));
            }
            let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX_CODES));
            while let Some(code) = seq.next_element()? {
                if out.len() == MAX_CODES {
                    return Err(A::Error::custom("too many code witnesses"));
                }
                out.push(code);
            }
            Ok(out)
        }
    }
    d.deserialize_seq(Visitor)
}
#[serde_as]
#[derive(Serialize, Deserialize)]
struct RawInput<P: NodePrimitives> {
    #[serde_as(as = "BlockRlp")]
    current_block: Block<P::SignedTx>,
    #[serde_as(as = "Vec<alloy_consensus::serde_bincode_compat::Header>")]
    ancestor_headers: Vec<Header>,
    parent_state: EthereumState,
    #[serde(deserialize_with = "codes")]
    bytecodes: Vec<RawCode>,
    custom_beneficiary: Option<alloy_primitives::Address>,
    opcode_tracking: bool,
}
/// Private construction keeps parsed modules and immutable raw identities together. Callers
/// may extract the legacy input, or execute it inside the verified catalogue scope.
#[derive(Debug)]
pub struct DecodedWitness<P: NodePrimitives> {
    input: ClientExecutorInput<P>,
    code: Vec<VerifiedCode>,
}
impl<P: NodePrimitives> DecodedWitness<P> {
    pub fn input(&self) -> &ClientExecutorInput<P> {
        &self.input
    }
    pub fn into_input(self) -> ClientExecutorInput<P> {
        self.input
    }
    pub fn with_input<T>(self, run: impl FnOnce(ClientExecutorInput<P>) -> T) -> T {
        with_verified_codes(&self.code, || run(self.input))
    }
}
/// Accept exactly one v1 witness, or the unchanged legacy fixed-int bincode representation.
pub fn decode<P: NodePrimitives>(bytes: &[u8]) -> bincode::Result<DecodedWitness<P>> {
    if bytes.len() as u64 > MAX_WITNESS_BYTES {
        return Err(error("STF witness capacity exceeded"));
    }
    if !bytes.starts_with(MAGIC) {
        return Ok(DecodedWitness { input: options().deserialize(bytes)?, code: vec![] });
    }
    if bytes.get(MAGIC.len()) != Some(&VERSION) {
        return Err(error("unsupported STF witness version"));
    }
    let raw: RawInput<P> = options().deserialize(&bytes[MAGIC.len() + 1..])?;
    let mut verified = Vec::new();
    let mut bytecodes = Vec::with_capacity(raw.bytecodes.len());
    for RawCode(bytes) in raw.bytecodes {
        if bytes.starts_with(&fluentbase_types::RWASM_SIG) {
            let code = VerifiedCode::from_raw(bytes).map_err(error)?;
            bytecodes.push(Bytecode::new_rwasm(code.module().clone(), Some(code.raw().clone())));
            verified.push(code);
        } else {
            bytecodes.push(Bytecode::new_raw_checked(bytes).map_err(error)?);
        }
    }
    Ok(DecodedWitness {
        input: ClientExecutorInput {
            current_block: raw.current_block,
            ancestor_headers: raw.ancestor_headers,
            parent_state: raw.parent_state,
            bytecodes,
            custom_beneficiary: raw.custom_beneficiary,
            opcode_tracking: raw.opcode_tracking,
        },
        code: verified,
    })
}
/// Host-side encoder; code uses its original bytes rather than serializing parsed opcode trees.
pub fn encode_raw<P: NodePrimitives>(input: &ClientExecutorInput<P>) -> bincode::Result<Vec<u8>> {
    if input.bytecodes.len() > MAX_CODES {
        return Err(error("too many code witnesses"));
    }
    let mut bytecodes = Vec::with_capacity(input.bytecodes.len());
    for code in &input.bytecodes {
        let bytes = code.original_bytes();
        if bytes.len() > MAX_CODE_BYTES {
            return Err(error("code witness capacity exceeded"));
        }
        bytecodes.push(RawCode(bytes));
    }
    let raw = RawInput::<P> {
        current_block: input.current_block.clone(),
        ancestor_headers: input.ancestor_headers.clone(),
        parent_state: input.parent_state.clone(),
        bytecodes,
        custom_beneficiary: input.custom_beneficiary,
        opcode_tracking: input.opcode_tracking,
    };
    let mut bytes = MAGIC.to_vec();
    bytes.push(VERSION);
    bytes.extend(options().serialize(&raw)?);
    if bytes.len() as u64 > MAX_WITNESS_BYTES {
        return Err(error("STF witness capacity exceeded"));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn code_count_and_complete_oversized_code_are_bounded() {
        #[derive(Deserialize)]
        struct Codes(#[serde(deserialize_with = "codes")] Vec<RawCode>);
        assert!(options().deserialize::<Codes>(&u64::MAX.to_le_bytes()).is_err());
        assert!(options().deserialize::<Codes>(&((MAX_CODES + 1) as u64).to_le_bytes()).is_err());
        let empty = options().deserialize::<Codes>(&0u64.to_le_bytes()).unwrap();
        assert!(empty.0.is_empty());
        let mut bytes = ((MAX_CODE_BYTES + 1) as u64).to_le_bytes().to_vec();
        bytes.resize(8 + MAX_CODE_BYTES + 1, 0);
        assert!(options().deserialize::<RawCode>(&bytes).is_err());
    }
    #[test]
    fn hostile_code_length_fails_before_allocation() {
        assert!(options().deserialize::<RawCode>(&u64::MAX.to_le_bytes()).is_err());
        assert!(options()
            .deserialize::<RawCode>(&((MAX_CODE_BYTES + 1) as u64).to_le_bytes())
            .is_err());
    }
}
