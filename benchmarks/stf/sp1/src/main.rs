#![no_main]
sp1_zkvm::entrypoint!(main);

#[path = "../../shared.rs"]
mod shared;

pub fn main() {
    let bytes = sp1_zkvm::io::read_vec();
    let input = shared::decode_witness(&bytes).expect("invalid STF witness encoding");
    let (header, bridge) = shared::execute_witness(input).expect("invalid STF block");
    sp1_zkvm::io::commit_slice(&shared::public_values(&header, &bridge));
}
