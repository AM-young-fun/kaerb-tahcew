//! The wxapi binary: the app lives in the library so the tests can drive the
//! handlers directly. The library entry point already builds the runtime.

fn main() -> anyhow::Result<()> {
    wxapi::main()
}
