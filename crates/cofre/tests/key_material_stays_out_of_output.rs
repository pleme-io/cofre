use std::process::{Command, Output};

const PLAN_SLICE: &str = r#"[{"yaml_path":"gh.deploy.repo","policy":{"kind":"ssh-keypair","algo":"ed25519","comment":"git@github.com:o/r.git"},"force":false}]"#;

fn run_hook(dir: &std::path::Path) -> Output {
    let plan = dir.join("plan.json");
    std::fs::write(&plan, PLAN_SLICE).unwrap();
    Command::new(env!("CARGO_BIN_EXE_cofre"))
        .arg("__sops-editor-hook")
        .arg(dir.join("plain.yaml"))
        .env("COFRE_SOPS_PLAN_PATH", &plan)
        .env("COFRE_SOPS_RESULT_PATH", dir.join("result.json"))
        .output()
        .unwrap()
}

fn halves(body: &str) -> (String, String) {
    let doc = suminuri_yaml::parse(body).unwrap().roots.remove(0);
    let get = |k: &str| match doc
        .get("gh")
        .and_then(|v| v.get("deploy"))
        .and_then(|v| v.get("repo"))
        .and_then(|v| v.get(k))
    {
        Some(suminuri_yaml::Value::Scalar(s)) => s.value.clone(),
        other => panic!("{k} missing: {other:?}"),
    };
    (get("private"), get("public"))
}

fn assert_absent(haystack: &[u8], private: &str, public: &str, what: &str) {
    let text = String::from_utf8_lossy(haystack);
    let body_lines = private.lines().filter(|l| !l.starts_with("-----"));
    for line in body_lines {
        assert!(!text.contains(line), "{what} carries private key bytes");
    }
    let blob = public.split(' ').nth(1).unwrap();
    assert!(!text.contains(blob), "{what} carries public key bytes");
    assert!(!text.contains("OPENSSH"), "{what} carries a PEM marker");
}

#[test]
fn hook_writes_the_keypair_and_prints_none_of_it() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("plain.yaml"), "other: kept\n").unwrap();

    let out = run_hook(dir.path());
    assert!(out.status.success(), "hook failed: {:?}", out.status);

    let body = std::fs::read_to_string(dir.path().join("plain.yaml")).unwrap();
    let (private, public) = halves(&body);
    let key = ssh_key::PrivateKey::from_openssh(private.as_bytes()).unwrap();
    assert_eq!(key.comment(), "git@github.com:o/r.git");
    assert_eq!(key.public_key().to_openssh().unwrap(), public);

    let result = std::fs::read(dir.path().join("result.json")).unwrap();
    assert_eq!(
        String::from_utf8(result.clone()).unwrap(),
        r#"[{"yaml_path":"gh.deploy.repo","outcome":"wrote"}]"#
    );
    assert_absent(&out.stdout, &private, &public, "stdout");
    assert_absent(&out.stderr, &private, &public, "stderr");
    assert_absent(&result, &private, &public, "result file");
}

#[test]
fn second_hook_run_leaves_the_keypair_and_file_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("plain.yaml"), "other: kept\n").unwrap();
    assert!(run_hook(dir.path()).status.success());
    let first = std::fs::read_to_string(dir.path().join("plain.yaml")).unwrap();

    let out = run_hook(dir.path());
    assert!(out.status.success());
    assert_eq!(
        std::fs::read_to_string(dir.path().join("plain.yaml")).unwrap(),
        first
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("result.json")).unwrap(),
        r#"[{"yaml_path":"gh.deploy.repo","outcome":"skipped"}]"#
    );
    let (private, public) = halves(&first);
    assert_absent(&out.stdout, &private, &public, "stdout");
    assert_absent(&out.stderr, &private, &public, "stderr");
}

#[test]
fn mock_apply_of_a_keypair_plan_prints_counts_only() {
    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("plan.yaml");
    std::fs::write(
        &manifest,
        "apiVersion: pleme.io/v1\nkind: SecretMaterializationPlan\nmetadata:\n  name: deploy-keys\ntest_only: true\nsecrets:\n  - name: repo-deploy-key\n    backend:\n      kind: mock\n      name: repo\n    generation:\n      kind: ssh-keypair\n      algo: ed25519\n      comment: git@github.com:o/r.git\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_cofre"))
        .args(["apply", "--mock", "--manifest"])
        .arg(&manifest)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.starts_with("wrote: 1 | skipped: 0 | errored: 0"),
        "{stdout}"
    );
    for stream in [&out.stdout, &out.stderr] {
        let text = String::from_utf8_lossy(stream);
        assert!(!text.contains("ssh-ed25519"));
        assert!(!text.contains("OPENSSH"));
    }
}
