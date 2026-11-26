//! Keeps MinGW GNU linker arguments and response files purely ASCII while
//! building inside a Windows path containing non-ASCII characters (e.g. D:\实验\3).
use std::{
    env, fs,
    path::PathBuf,
    process::{Command, ExitCode},
};

fn replace_case_insensitive_ascii_prefix(input: &str, from: &str, to: &str) -> String {
    // Handle drive letter case differences (d:\... vs D:\...) safely without altering non-ASCII case.
    let mut out = input.replace(from, to);
    if let Some((first, rest)) = from.split_once(':') {
        let lower_drive = format!("{}:{}", first.to_ascii_lowercase(), rest);
        let upper_drive = format!("{}:{}", first.to_ascii_uppercase(), rest);
        out = out.replace(&lower_drive, to).replace(&upper_drive, to);
    }
    out
}

fn remap(value: &str, root: &str, alias: &str) -> String {
    let step1 = replace_case_insensitive_ascii_prefix(
        value,
        &root.replace('\\', "\\\\"),
        &alias.replace('\\', "\\\\"),
    );
    let step2 = replace_case_insensitive_ascii_prefix(&step1, root, alias);
    replace_case_insensitive_ascii_prefix(
        &step2,
        &root.replace('\\', "/"),
        &alias.replace('\\', "/"),
    )
}

fn run() -> Result<i32, Box<dyn std::error::Error>> {
    let root = env::var("SEA_TOOL_LINK_ROOT").ok().unwrap_or_default();
    let alias = env::var("SEA_TOOL_LINK_ALIAS").ok().unwrap_or_default();
    let do_remap = !root.is_empty() && !alias.is_empty() && root != alias;
    let linker = env::var("SEA_TOOL_GNU_LINKER")?;
    let lld_dir = env::var("SEA_TOOL_GNU_LLD_DIR").ok().unwrap_or_default();
    let rsp_dir = env::var("SEA_TOOL_RSP_DIR").unwrap_or_else(|_| format!("{alias}\\.build"));
    let mut arguments = Vec::new();
    let mut temporary = Vec::<PathBuf>::new();

    if !lld_dir.is_empty() {
        arguments.push("-B".to_string());
        arguments.push(lld_dir);
        arguments.push("-fuse-ld=lld".to_string());
        arguments.push("-fno-use-linker-plugin".to_string());
    }

    let result = (|| {
        for argument in env::args().skip(1) {
            if !do_remap {
                arguments.push(argument);
                continue;
            }
            let response = argument
                .strip_prefix('@')
                .map(|path| ("@", path))
                .or_else(|| argument.strip_prefix("-Wl,@").map(|path| ("-Wl,@", path)));

            if let Some((prefix, path)) = response {
                let contents = fs::read_to_string(path)?;
                let target = PathBuf::from(format!(
                    "{rsp_dir}\\gnu-link-{}-{}.rsp",
                    std::process::id(),
                    temporary.len()
                ));
                fs::write(&target, remap(&contents, &root, &alias))?;
                arguments.push(format!("{prefix}{}", target.display()));
                temporary.push(target);
            } else {
                arguments.push(remap(&argument, &root, &alias));
            }
        }
        Ok(Command::new(linker)
            .args(arguments)
            .status()?
            .code()
            .unwrap_or(1))
    })();

    for path in temporary {
        let _ = fs::remove_file(path);
    }
    result
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code as u8),
        Err(error) => {
            eprintln!("Sea Tool MinGW linker wrapper error: {error}");
            ExitCode::FAILURE
        }
    }
}
