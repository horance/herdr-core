//! FreeBSD's facts about processes and this boot, read through sysctl: there
//! is no /proc to count on. A start is kept in microseconds since boot, the
//! clock `uptime` reads, so a wall clock set back can't move it.

use std::io;
use std::mem::size_of;
use std::path::PathBuf;
use std::ptr::{null, null_mut};

fn read(mib: &[libc::c_int]) -> io::Result<Vec<u8>> {
    let mut size = 0;
    loop {
        if unsafe { libc::sysctl(mib.as_ptr(), mib.len() as u32, null_mut(), &mut size, null(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // Processes come and go between asking for the size and reading.
        let mut buf = vec![0u8; size + size / 4 + 4096];
        size = buf.len();
        if unsafe { libc::sysctl(mib.as_ptr(), mib.len() as u32, buf.as_mut_ptr().cast(), &mut size, null(), 0) } == 0 {
            buf.truncate(size);
            return Ok(buf);
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ENOMEM) {
            return Err(error);
        }
    }
}

fn proc_mib(what: libc::c_int, arg: libc::c_int) -> [libc::c_int; 4] {
    [libc::CTL_KERN, libc::KERN_PROC, what, arg]
}

fn procs(what: libc::c_int, arg: libc::c_int) -> io::Result<Vec<libc::kinfo_proc>> {
    let bytes = read(&proc_mib(what, arg))?;
    let size = size_of::<libc::kinfo_proc>();
    bytes
        .chunks_exact(size)
        .map(|chunk| {
            let p: libc::kinfo_proc = unsafe { std::ptr::read_unaligned(chunk.as_ptr().cast()) };
            // Another layout than libc's: its fields would be garbage.
            (p.ki_structsize as usize == size)
                .then_some(p)
                .ok_or_else(|| io::Error::other("kinfo_proc differs from this libc's"))
        })
        .collect()
}

/// `pid`'s entry; None when there is no such process.
pub(crate) fn process(pid: i32) -> io::Result<Option<libc::kinfo_proc>> {
    match procs(libc::KERN_PROC_PID, pid) {
        Err(error) if error.raw_os_error() == Some(libc::ESRCH) => Ok(None),
        found => Ok(found?.into_iter().next()),
    }
}

/// Every process (not the kernel's threads), zombies included.
pub(crate) fn processes() -> io::Result<Vec<libc::kinfo_proc>> {
    procs(libc::KERN_PROC_PROC, 0)
}

pub(crate) fn zombie(p: &libc::kinfo_proc) -> bool {
    p.ki_stat == libc::SZOMB
}

pub(crate) fn name(p: &libc::kinfo_proc) -> String {
    let comm: Vec<u8> = p.ki_comm.iter().take_while(|c| **c != 0).map(|c| *c as u8).collect();
    String::from_utf8_lossy(&comm).into_owned()
}

/// When the kernel started `p`, on `uptime`'s clock. `ki_start` is the boot
/// time plus that, so the boot time as of now takes it back out.
pub(crate) fn started(p: &libc::kinfo_proc, boot: u64) -> u64 {
    let start = p.ki_start.tv_sec as u64 * 1_000_000 + p.ki_start.tv_usec as u64;
    start.saturating_sub(boot)
}

/// The boot time in microseconds, on the wall clock, as the kernel holds it now.
pub(crate) fn boot_micros() -> Option<u64> {
    let bytes = read(&[libc::CTL_KERN, libc::KERN_BOOTTIME]).ok()?;
    let time: libc::timeval =
        unsafe { std::ptr::read_unaligned(bytes.get(..size_of::<libc::timeval>())?.as_ptr().cast()) };
    Some(time.tv_sec as u64 * 1_000_000 + time.tv_usec as u64)
}

/// Microseconds since boot, the way the kernel stamps a process start: the
/// coarse clock, which is never ahead of it.
pub(crate) fn uptime() -> u64 {
    let mut t: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC_FAST, &mut t) };
    t.tv_sec as u64 * 1_000_000 + t.tv_nsec as u64 / 1000
}

/// This boot's identity: when it started.
pub(crate) fn boot_id() -> io::Result<String> {
    let boot = boot_micros().ok_or_else(|| io::Error::other("boot time unreadable"))?;
    Ok(format!("{boot}"))
}

/// What the kernel says the machine is: its host UUID, kept in /etc/hostid.
pub(crate) fn host_uuid() -> Option<String> {
    let mut bytes = [0u8; 64];
    let mut size = bytes.len();
    let ok = unsafe {
        libc::sysctlbyname(c"kern.hostuuid".as_ptr(), bytes.as_mut_ptr().cast(), &mut size, null_mut(), 0) == 0
    };
    let text = std::str::from_utf8(bytes.get(..size)?).ok()?.trim_end_matches('\0').trim();
    (ok && !text.is_empty() && text.chars().any(|c| c.is_ascii_hexdigit() && c != '0')).then(|| text.to_string())
}

/// `kern.proc.args` or `.env` of `pid`: its NUL-ended strings, read at once
/// into a buffer that holds any (`kern.argmax`). No size query first: it reads
/// every string too, and gets nothing when one can't be read. For a few
/// processes in a hundred the kernel can't read the last few of them, for as
/// long as they live: it fails with ENOMEM after the whole strings before
/// them, which are kept.
fn strings(what: libc::c_int, pid: i32) -> Option<Vec<u8>> {
    static CAP: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let cap = *CAP.get_or_init(|| {
        let (mut max, mut size) = (0 as libc::c_int, size_of::<libc::c_int>());
        let ok = unsafe { libc::sysctlbyname(c"kern.argmax".as_ptr(), (&raw mut max).cast(), &mut size, null(), 0) };
        if ok == 0 && max > 0 { max as usize } else { 512 << 10 }
    });
    let mib = proc_mib(what, pid);
    let mut buf = vec![0u8; cap];
    let mut len = buf.len();
    let done = unsafe { libc::sysctl(mib.as_ptr(), mib.len() as u32, buf.as_mut_ptr().cast(), &mut len, null(), 0) };
    let unreadable = done != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ENOMEM) && len > 0;
    if done != 0 && !unreadable {
        return None;
    }
    buf.truncate(len);
    if unreadable {
        buf.truncate(whole_strings(&buf).len());
    }
    Some(buf)
}

/// `bytes` up to the last NUL: the strings that are whole.
fn whole_strings(bytes: &[u8]) -> &[u8] {
    &bytes[..bytes.iter().rposition(|b| *b == 0).map_or(0, |at| at + 1)]
}

/// The arguments `pid` runs with, as it has them now.
pub(crate) fn args(pid: i32) -> Option<Vec<String>> {
    let bytes = strings(libc::KERN_PROC_ARGS, pid)?;
    let args = bytes.strip_suffix(&[0]).unwrap_or(&bytes);
    Some(if args.is_empty() {
        Vec::new()
    } else {
        args.split(|b| *b == 0).map(|a| String::from_utf8_lossy(a).into_owned()).collect()
    })
}

/// NUL-separated `KEY=value` entries of `pid`'s environment, if it is ours to read.
pub(crate) fn environ(pid: i32) -> Option<Vec<u8>> {
    strings(libc::KERN_PROC_ENV, pid)
}

pub(crate) fn cwd(pid: i32) -> Option<String> {
    let bytes = read(&proc_mib(libc::KERN_PROC_CWD, pid)).ok()?;
    let path = bytes.get(std::mem::offset_of!(libc::kinfo_file, kf_path)..)?;
    let path = &path[..path.iter().position(|b| *b == 0)?];
    (!path.is_empty()).then(|| String::from_utf8_lossy(path).into_owned())
}

pub(crate) fn exe(pid: i32) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let mut path = read(&proc_mib(libc::KERN_PROC_PATHNAME, pid)).ok()?;
    path.truncate(path.iter().position(|b| *b == 0)?);
    (!path.is_empty()).then(|| PathBuf::from(std::ffi::OsString::from_vec(path)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_this_process_the_way_the_kernel_has_it() {
        let me = std::process::id() as i32;
        let p = process(me).unwrap().expect("this process");
        assert_eq!(p.ki_pid, me);
        assert_eq!(p.ki_ppid as u32, std::os::unix::process::parent_id());
        assert!(!zombie(&p));
        assert!(!name(&p).is_empty());
        assert_eq!(args(me).unwrap(), std::env::args().collect::<Vec<_>>());
        assert_eq!(cwd(me).unwrap(), std::env::current_dir().unwrap().to_str().unwrap());
        assert_eq!(exe(me).unwrap().canonicalize().unwrap(), std::env::current_exe().unwrap().canonicalize().unwrap());
        let env = environ(me).unwrap();
        assert!(env.split(|b| *b == 0).any(|e| e.starts_with(b"PATH=")));
        assert!(processes().unwrap().iter().any(|p| p.ki_pid == me));
    }

    #[test]
    fn only_whole_strings_are_kept() {
        assert_eq!(whole_strings(b"A=1\0B=2\0C="), b"A=1\0B=2\0");
        assert_eq!(whole_strings(b"A=1\0"), b"A=1\0");
        assert_eq!(whole_strings(b"A="), b"");
        assert_eq!(whole_strings(b""), b"");
    }

    #[test]
    fn a_process_that_is_gone_is_none() {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id() as i32;
        child.wait().unwrap();
        assert!(process(pid).unwrap().is_none());
    }

    #[test]
    fn a_start_is_on_the_uptime_clock() {
        let before = uptime();
        let mut child = std::process::Command::new("sleep").arg("5").spawn().unwrap();
        let after = uptime();
        let start = started(&process(child.id() as i32).unwrap().unwrap(), boot_micros().unwrap());
        child.kill().unwrap();
        child.wait().unwrap();
        // A sweep stamps a token with `uptime` before it starts anything: no start can be earlier.
        assert!(start >= before && start <= after + 1_000_000, "{before} <= {start} <= {after}");
    }
}
