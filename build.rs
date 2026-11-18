fn main() {
    let config = slint_build::CompilerConfiguration::new().with_style("fluent-light".into());
    slint_build::compile_with_config("ui/main_window.slint", config)
        .expect("Failed to compile Slint UI (ui/main_window.slint)");
}
