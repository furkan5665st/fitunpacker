use anyhow::{bail, Context, Result};
use libloading::{Library, Symbol};
use std::ffi::{CStr, CString};
use std::io::{self, Write};
use std::os::raw::c_char;
use std::path::PathBuf;

type FreeArcCallback = unsafe extern "system" fn(
    what: *const c_char,
    int1: isize,
    int2: isize,
    str_arg: *const c_char,
) -> isize;

type FreeArcExtractFn = unsafe extern "C" fn(
    callback: FreeArcCallback,
    a1: *const c_char,
    a2: *const c_char,
    a3: *const c_char,
    a4: *const c_char,
    a5: *const c_char,
    a6: *const c_char,
    a7: *const c_char,
    a8: *const c_char,
    null_term: *const c_char,
) -> i32;

type UnloadDllFn = unsafe extern "C" fn();

fn combine_64(int1: isize, int2: isize) -> u64 {
    #[cfg(target_pointer_width = "64")]
    {
        if (int1 as u64) > u32::MAX as u64 {
            return int1 as u64;
        }
    }
    ((int2 as u32 as u64) << 32) | (int1 as u32 as u64)
}

unsafe extern "system" fn unarc_callback(
    what: *const c_char,
    int1: isize,
    int2: isize,
    str_arg: *const c_char,
) -> isize {
    let what_str = if what.is_null() {
        ""
    } else {
        CStr::from_ptr(what).to_str().unwrap_or("")
    };

    match what_str {
        "origsize" => {
            let total = combine_64(int1, int2);
            println!("@@ORIGSIZE:{total}");
            let _ = io::stdout().flush();
        }
        "write" => {
            let written = combine_64(int1, int2);
            println!("@@WRITE:{written}");
            let _ = io::stdout().flush();
        }
        "filename" => {
            if !str_arg.is_null() {
                if let Ok(name) = CStr::from_ptr(str_arg).to_str() {
                    println!("@@FILE:{name}");
                    let _ = io::stdout().flush();
                }
            }
        }
        "error" => {
            let msg = if str_arg.is_null() {
                ""
            } else {
                CStr::from_ptr(str_arg).to_str().unwrap_or("")
            };
            println!("@@ERROR:{}:{msg}", int1 as i32);
            let _ = io::stdout().flush();
        }
        _ => {}
    }

    0 // FREEARC_OK
}

struct WorkerArgs {
    runtime: PathBuf,
    archive: PathBuf,
    dest: PathBuf,
    work: PathBuf,
    arc_ini: PathBuf,
    password: Option<String>,
}

fn parse_args() -> Result<WorkerArgs> {
    let mut runtime = None;
    let mut archive = None;
    let mut dest = None;
    let mut work = None;
    let mut arc_ini = None;
    let mut password = None;

    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--runtime" => runtime = it.next().map(PathBuf::from),
            "--archive" => archive = it.next().map(PathBuf::from),
            "--dest" => dest = it.next().map(PathBuf::from),
            "--work" => work = it.next().map(PathBuf::from),
            "--arc-ini" => arc_ini = it.next().map(PathBuf::from),
            "--password" => password = it.next(),
            other => bail!("Bilinmeyen worker parametresi: {other}"),
        }
    }

    Ok(WorkerArgs {
        runtime: runtime.context("--runtime eksik")?,
        archive: archive.context("--archive eksik")?,
        dest: dest.context("--dest eksik")?,
        work: work.context("--work eksik")?,
        arc_ini: arc_ini.context("--arc-ini eksik")?,
        password,
    })
}

fn main() -> Result<()> {
    let args = parse_args()?;
    let dll_path = args.runtime.join("unarc.dll");
    if !dll_path.exists() {
        bail!("unarc.dll bulunamadı: {}", dll_path.display());
    }

    // Prepend runtime dir to PATH and set current working directory so unarc.dll locates CLS plugins & arc.ini
    let old_path = std::env::var_os("PATH").unwrap_or_default();
    let mut new_path = std::ffi::OsString::from(args.runtime.as_os_str());
    new_path.push(";");
    new_path.push(old_path);
    std::env::set_var("PATH", new_path);
    std::env::set_current_dir(&args.runtime)
        .with_context(|| format!("Çalışma dizini değiştirilemedi: {}", args.runtime.display()))?;

    let lib = unsafe {
        Library::new(&dll_path)
            .with_context(|| format!("unarc.dll yüklenemedi: {}", dll_path.display()))?
    };

    let rc = {
        let extract_fn: Symbol<FreeArcExtractFn> = unsafe {
            lib.get(b"FreeArcExtract\0")
                .context("unarc.dll içinde FreeArcExtract bulunamadı")?
        };

        let c_cmd = CString::new("x")?;
        let c_overwrite = CString::new("-o+")?;
        let c_cfg = CString::new(format!("-cfg{}", args.arc_ini.display()))?;
        let c_dp = CString::new(format!("-dp{}", args.dest.display()))?;
        let c_work = CString::new(format!("-w{}", args.work.display()))?;
        let c_pw = match &args.password {
            Some(pw) if !pw.is_empty() => Some(CString::new(format!("-p{pw}"))?),
            _ => None,
        };
        let c_sep = CString::new("--")?;
        let c_archive = CString::new(args.archive.to_string_lossy().as_ref())?;

        unsafe {
            if let Some(pw) = &c_pw {
                extract_fn(
                    unarc_callback,
                    c_cmd.as_ptr(),
                    c_overwrite.as_ptr(),
                    c_cfg.as_ptr(),
                    c_dp.as_ptr(),
                    c_work.as_ptr(),
                    pw.as_ptr(),
                    c_sep.as_ptr(),
                    c_archive.as_ptr(),
                    std::ptr::null(),
                )
            } else {
                extract_fn(
                    unarc_callback,
                    c_cmd.as_ptr(),
                    c_overwrite.as_ptr(),
                    c_cfg.as_ptr(),
                    c_dp.as_ptr(),
                    c_work.as_ptr(),
                    c_sep.as_ptr(),
                    c_archive.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            }
        }
    };

    println!("@@DONE:{rc}");
    let _ = io::stdout().flush();

    unsafe {
        if let Ok(unload) = lib.get::<UnloadDllFn>(b"UnloadDLL\0") {
            unload();
        }
    }

    if rc != 0 {
        std::process::exit(rc);
    }
    Ok(())
}
