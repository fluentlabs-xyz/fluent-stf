//! CPU execution, real compressed proving, and independent receipt verification.
use anyhow::{ensure, Context, Result};
use clap::{Parser, ValueEnum};
use fluent_stf_benchmarks::fixture::{self, Fixture};
use serde_json::json;
use sp1_sdk::{
    Elf, HashableKey, ProveRequest, Prover, ProverClient, ProvingKey, SP1Proof,
    SP1ProofWithPublicValues, SP1PublicValues, SP1Stdin,
};
use std::{fs, path::PathBuf, time::Instant};

#[derive(Clone, Copy, ValueEnum)]
enum Mode {
    Execute,
    Prove,
    Verify,
}
#[derive(Parser)]
struct Args {
    #[arg(long)]
    fixture: String,
    #[arg(long)]
    elf: PathBuf,
    #[arg(long, value_enum)]
    mode: Mode,
    #[arg(long)]
    output: PathBuf,
    /// Required for prove (new file) and verify (existing file).
    #[arg(long)]
    proof: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    ensure!(!args.output.exists(), "output already exists");
    if matches!(args.mode, Mode::Prove | Mode::Verify) {
        ensure!(args.proof.is_some(), "--proof is required for prove/verify");
    }
    if matches!(args.mode, Mode::Prove) {
        ensure!(!args.proof.as_ref().unwrap().exists(), "proof already exists");
    }
    let loading = Instant::now();
    let fixture = Fixture::load(&fixture::root().join(&args.fixture))?;
    let elf_bytes = fs::read(&args.elf).context("read benchmark guest ELF")?;
    let elf_sha256 = fixture::sha256(&elf_bytes);
    let elf = Elf::from(elf_bytes);
    let mut stdin = SP1Stdin::new();
    stdin.write_vec(fixture.bytes.clone());
    let loading_ms = loading.elapsed().as_secs_f64() * 1000.0;
    let initialization = Instant::now();
    // Explicit CPU backend: never SP1_PROVER, network, mock, or experimental mode.
    let client = ProverClient::builder().cpu().build().await;
    let initialization_ms = initialization.elapsed().as_secs_f64() * 1000.0;
    let mut output = json!({
        "backend":"sp1-cpu", "scope":"core-stf", "fixture":args.fixture,
        "input_sha256":fixture.expected.input_sha256, "elf_sha256":elf_sha256,
        "transactions":fixture.expected.transactions, "loading_ms":loading_ms,
        "initialization_ms":initialization_ms, "circuit_version":client.version(),
        "proof_generated":false,
    });
    match args.mode {
        Mode::Execute => {
            let start = Instant::now();
            let (public, report) = client.execute(elf, stdin).await?;
            output["execution_ms"] = json!(start.elapsed().as_secs_f64() * 1000.0);
            ensure!(
                public.as_slice() == fixture.expected.public_values(),
                "SP1 public values differ from golden STF result"
            );
            ensure!(report.exit_code == 0, "SP1 guest exited unsuccessfully: {}", report.exit_code);
            output["stage_cycles"] = json!(report.cycle_tracker);
            output["instructions"] = json!(report.total_instruction_count());
            output["syscalls"] = json!(report.total_syscall_count());
            output["mode"] = json!("execute");
        }
        Mode::Prove | Mode::Verify => {
            let start = Instant::now();
            let pk = client.setup(elf).await?;
            output["setup_ms"] = json!(start.elapsed().as_secs_f64() * 1000.0);
            output["vkey"] = json!(pk.verifying_key().bytes32());
            let path = args.proof.as_ref().unwrap();
            let proof = if matches!(args.mode, Mode::Prove) {
                let start = Instant::now();
                let proof = client.prove(&pk, stdin).compressed().await?;
                output["proving_ms"] = json!(start.elapsed().as_secs_f64() * 1000.0);
                output["proof_generated"] = json!(true);
                output["mode"] = json!("prove");
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent)?;
                }
                proof.save(path)?;
                proof
            } else {
                output["mode"] = json!("verify");
                SP1ProofWithPublicValues::load(path)?
            };
            ensure!(
                matches!(&proof.proof, SP1Proof::Compressed(_)),
                "expected a compressed SP1 receipt"
            );
            let start = Instant::now();
            client.verify(&proof, pk.verifying_key(), None)?;
            output["verification_ms"] = json!(start.elapsed().as_secs_f64() * 1000.0);
            ensure!(
                proof.public_values.as_slice() == fixture.expected.public_values(),
                "proof statement differs from fixture"
            );
            // A receipt must bind its public statement, not merely deserialize successfully.
            let mut corrupted = proof.clone();
            let mut public = corrupted.public_values.as_slice().to_vec();
            public[0] ^= 1;
            corrupted.public_values = SP1PublicValues::from(&public);
            ensure!(
                client.verify(&corrupted, pk.verifying_key(), None).is_err(),
                "tampered public values were accepted"
            );
            output["tampered_statement_rejected"] = json!(true);
            output["proof_verified"] = json!(true);
            output["proof_bytes"] = json!(fs::metadata(path)?.len());
        }
    }
    output["expected_output_matches"] = json!(true);
    output["public_values"] = json!(hex::encode(fixture.expected.public_values()));
    if let Some(parent) = args.output.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(args.output, serde_json::to_vec_pretty(&output)?)?;
    println!("{output}");
    Ok(())
}
