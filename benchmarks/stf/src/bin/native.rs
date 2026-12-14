use anyhow::{ensure, Result};
use clap::Parser;
use fluent_stf_benchmarks::{
    fixture::{self, Fixture},
    shared,
};
use serde_json::json;
use std::{fs, path::PathBuf, time::Instant};
#[derive(Parser)]
struct Args {
    #[arg(long)]
    fixture: String,
    #[arg(long)]
    output: PathBuf,
}
fn main() -> Result<()> {
    let args = Args::parse();
    ensure!(!args.output.exists(), "output already exists");
    let t = Instant::now();
    let fixture = Fixture::load(&fixture::root().join(&args.fixture))?;
    let loading_ms = t.elapsed().as_secs_f64() * 1000.;
    let t = Instant::now();
    let input = shared::decode(&fixture.bytes)?;
    let (header, bridge) = shared::execute(input)?;
    let execution_ms = t.elapsed().as_secs_f64() * 1000.;
    fixture.expected.check(&header, &bridge)?;
    let report = json!({"backend":"native","scope":"core-stf","fixture":args.fixture,"input_sha256":fixture.expected.input_sha256,"transactions":fixture.expected.transactions,"loading_ms":loading_ms,"execution_ms":execution_ms,"expected_output_matches":true,"public_values":hex::encode(shared::public_values(&header,&bridge)),"proof_generated":false});
    if let Some(p) = args.output.parent() {
        fs::create_dir_all(p)?;
    }
    fs::write(&args.output, serde_json::to_vec_pretty(&report)?)?;
    println!("{report}");
    Ok(())
}
