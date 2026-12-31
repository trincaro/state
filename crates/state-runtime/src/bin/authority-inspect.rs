fn main() -> std::process::ExitCode {
    match trincaro_state_runtime::inspect_authority_store(
        &std::env::args().skip(1).collect::<Vec<_>>(),
    ) {
        Ok(v) => {
            println!("{v}");
            std::process::ExitCode::SUCCESS
        }
        Err(_) => {
            eprintln!("REFUSED: offline inspection failed; stop and retain original evidence");
            std::process::ExitCode::FAILURE
        }
    }
}
