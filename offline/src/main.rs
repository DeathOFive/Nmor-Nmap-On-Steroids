fn main() -> std::process::ExitCode {
    nmor_offline::dispatch().unwrap_or_else(|| {
        eprintln!("Offline edition. Try --report --help or --perc --help");
        std::process::ExitCode::from(2)
    })
}
