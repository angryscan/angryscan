//! Isolated single-threaded out-of-process worker host for native `ADS_ABI_V1` plugins.

fn main() {
    let code = ads_plugin_runtime::oop::run_host_from_env_args();
    std::process::exit(code);
}
