//! Resident and proportional footprint of a Linux workload, including its
//! unshare supervisor and active exec trees. This is not a cgroup working set.
//! RSS counts shared pages per mapping; use PSS for cross-workload comparisons.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Identity {
    parent: u32,
    started: u64,
}

fn identity(stat: &[u8]) -> Option<Identity> {
    // comm can contain spaces, ')' or non-UTF8. Fields 4 and 22 follow it.
    let tail = &stat[stat.iter().rposition(|c| *c == b')')? + 1..];
    let mut fields = std::str::from_utf8(tail).ok()?.split_ascii_whitespace();
    let parent = fields.nth(1)?.parse().ok()?;
    let started = fields.nth(17)?.parse().ok()?;
    Some(Identity { parent, started })
}

// The pid and start ticks a `/proc/<pid>/stat` line names.
#[cfg(target_os = "linux")]
pub(crate) fn recorded(stat: &[u8]) -> Option<(u32, u64)> {
    let pid = stat.split(|c| *c == b' ').next()?;
    let pid = std::str::from_utf8(pid).ok()?.parse().ok()?;
    Some((pid, identity(stat)?.started))
}

// Called before the Linux child can be reaped. Other backends have no local PID.
pub(crate) fn birth(pid: u32) -> Option<u64> {
    Some(identity(&fs::read(format!("/proc/{pid}/stat")).ok()?)?.started)
}

fn tree(proc: &Path, roots: &[(u32, u64)]) -> Option<BTreeMap<u32, Identity>> {
    if roots.is_empty() {
        return None;
    }
    let mut tasks = HashMap::new();
    let mut children = HashMap::<_, Vec<_>>::new();
    // /proc/PID/task/TID/children needs optional kernel features and misses
    // children forked by other threads unless each thread is traversed.
    for entry in fs::read_dir(proc).ok()? {
        let entry = entry.ok()?;
        let Ok(pid) = entry.file_name().to_str()?.parse::<u32>() else {
            continue;
        };
        let stat = match fs::read(entry.path().join("stat")) {
            Ok(stat) => stat,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        };
        let task = identity(&stat)?;
        tasks.insert(pid, task);
        children.entry(task.parent).or_default().push(pid);
    }
    let mut todo = Vec::new();
    for &(pid, started) in roots {
        if pid == 0 || tasks.get(&pid)?.started != started {
            return None;
        }
        todo.push(pid);
    }
    let mut result = BTreeMap::new();
    while let Some(pid) = todo.pop() {
        if result.insert(pid, *tasks.get(&pid)?).is_none() {
            todo.extend(children.remove(&pid).unwrap_or_default());
        }
    }
    Some(result)
}

fn bytes(rollup: &str, key: &str) -> Option<u64> {
    let line = rollup.lines().find_map(|line| line.strip_prefix(key))?;
    line.trim()
        .strip_suffix(" kB")?
        .trim()
        .parse::<u64>()
        .ok()?
        .checked_mul(1024)
}

pub(crate) struct Footprint {
    pub rss: u64,
    pub pss: u64,
    pub processes: usize,
}

pub(crate) fn sample(proc: &Path, roots: &[(u32, u64)]) -> Option<Footprint> {
    let tasks = tree(proc, roots)?;
    let (mut rss, mut pss) = (0u64, 0u64);
    for pid in tasks.keys() {
        let rollup = fs::read_to_string(proc.join(pid.to_string()).join("smaps_rollup")).ok()?;
        rss = rss.checked_add(bytes(&rollup, "Rss:")?)?;
        pss = pss.checked_add(bytes(&rollup, "Pss:")?)?;
    }
    // Reject churn, exited tasks, and PID reuse instead of charging a newly
    // spawned process or returning a partial total.
    if tasks != tree(proc, roots)? {
        return None;
    }
    Some(Footprint {
        rss,
        pss,
        processes: tasks.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolates_trees_and_rejects_stale_or_partial_data() {
        let dir = tempfile::tempdir().unwrap();
        let proc = dir.path();
        for (pid, parent) in [(10, 1), (11, 10), (12, 11), (13, 1), (14, 1)] {
            let path = proc.join(pid.to_string());
            fs::create_dir(&path).unwrap();
            fs::write(
                path.join("stat"),
                format!(
                    "{pid} (name ) with space) S {parent} {} {pid} 999\n",
                    "0 ".repeat(17)
                ),
            )
            .unwrap();
            fs::write(
                path.join("smaps_rollup"),
                format!("Rss:   {pid} kB\nPss:  2 kB\nPss_Anon: 1 kB\n"),
            )
            .unwrap();
        }
        // Main tree, separate exec, and an overlapping root. PID 14 is unrelated.
        let sample1 = sample(proc, &[(10, 10), (11, 11), (13, 13)]).unwrap();
        assert_eq!(sample1.processes, 4);
        assert_eq!(sample1.rss, 46 * 1024);
        assert_eq!(sample1.pss, 8 * 1024);
        assert!(sample(proc, &[(10, 9)]).is_none());
        assert!(sample(proc, &[]).is_none());
        fs::write(proc.join("11/smaps_rollup"), "Rss: 10 kB\n").unwrap();
        assert!(sample(proc, &[(10, 10)]).is_none());
        assert!(bytes("Rss: 18446744073709551615 kB", "Rss:").is_none());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn reads_real_child_without_counting_parent() {
        let mut child = std::process::Command::new("sleep")
            .arg("10")
            .spawn()
            .unwrap();
        let pid = child.id();
        let root = (pid, birth(pid).unwrap());
        let result = sample(Path::new("/proc"), &[root]);
        let _ = child.kill();
        child.wait().unwrap();
        let stats = result.unwrap();
        assert_eq!(stats.processes, 1);
        assert!(stats.rss > 0 && stats.pss <= stats.rss);
        assert!(sample(Path::new("/proc"), &[root]).is_none());
    }
}
