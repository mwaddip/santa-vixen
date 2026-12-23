//! The harness's self-checks against a SANTA checkout: `$SANTA_DIR`, or the nearest ancestor of this crate holding
//! `vectors/grading.json` (a runner checked out as SANTA's submodule). Never skipped.
use santa_harness::{grading::Grading, oracle, parse_scope, read_scope, santa_commit, selection};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn santa() -> PathBuf {
    if let Ok(d) = std::env::var("SANTA_DIR") {
        return PathBuf::from(d);
    }
    let mut d = Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf();
    loop {
        if d.join("vectors").join("grading.json").is_file() {
            return d;
        }
        if !d.pop() {
            panic!("no SANTA checkout above this crate: set SANTA_DIR");
        }
    }
}

fn grading(santa: &Path) -> Grading {
    let doc: Value = serde_json::from_str(&fs::read_to_string(santa.join("vectors/grading.json")).unwrap()).unwrap();
    Grading::parse(&doc).unwrap()
}

/// A test's scratch directory, removed when the test ends.
struct Temp(PathBuf);
impl std::ops::Deref for Temp {
    type Target = PathBuf;
    fn deref(&self) -> &PathBuf {
        &self.0
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp(tag: &str) -> Temp {
    let d = std::env::temp_dir().join(format!("santa-harness-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    Temp(d)
}

/// A selection-oracle file path that is absolute or climbs out (`..`) is refused before anything is written.
#[test]
fn a_selection_path_that_leaves_the_tree_is_refused() {
    let s = santa();
    let name = format!("santa-harness-escape-{}.json", std::process::id());
    let escape = std::env::temp_dir().join(&name);
    let abs = temp("abs").join("abs.json");
    for rel in [format!("../../{name}"), abs.display().to_string()] {
        let fake = temp("leaves");
        fs::create_dir_all(fake.join("oracle")).unwrap();
        let doc = json!({"schema": "santa-oracle-selection/v1", "files": [{"path": rel}], "cases": []});
        fs::write(fake.join("oracle/x.json"), doc.to_string()).unwrap();
        let e = oracle::check(&fake, &grading(&s)).unwrap_err();
        assert!(e.contains("leaves the tree"), "{rel}: {e}");
    }
    let wrote = escape.exists() || abs.exists();
    let _ = fs::remove_file(&escape);
    assert!(!wrote, "a path outside the tree was written");
}

#[test]
fn the_verdict_and_selection_oracles_are_reproduced() {
    let s = santa();
    oracle::check(&s, &grading(&s)).unwrap();
}

#[test]
fn a_wrong_verdict_is_named() {
    let s = santa();
    let fake = temp("wrong-verdict");
    fs::create_dir_all(fake.join("oracle")).unwrap();
    fs::copy(s.join("oracle/selection.json"), fake.join("oracle/selection.json")).unwrap();
    let mut doc: Value =
        serde_json::from_str(&fs::read_to_string(s.join("oracle/verdicts-grading.json")).unwrap()).unwrap();
    let case = doc["cases"][0].clone();
    doc["cases"][0]["verdict"] = json!({"outcome": "not-implemented"});
    if case["verdict"] == doc["cases"][0]["verdict"] {
        doc["cases"][0]["verdict"] = json!({"outcome": "panicked"});
    }
    fs::write(fake.join("oracle/verdicts-grading.json"), doc.to_string()).unwrap();
    let e = oracle::check(&fake, &grading(&s)).unwrap_err();
    assert!(e.contains(case["name"].as_str().unwrap()), "{e}");
}

#[test]
fn an_unknown_oracle_schema_is_refused() {
    let s = santa();
    let fake = temp("unknown-oracle");
    fs::create_dir_all(fake.join("oracle")).unwrap();
    fs::write(fake.join("oracle/x.json"), json!({"schema": "santa-oracle-foo/v1", "cases": []}).to_string()).unwrap();
    let e = oracle::check(&fake, &grading(&s)).unwrap_err();
    assert!(e.contains("santa-oracle-foo/v1"), "{e}");
}

#[test]
fn the_santa_commit_follows_real_paths() {
    let s = santa();
    let out = Command::new("git").arg("-C").arg(&s).args(["rev-parse", "HEAD"]).output().unwrap();
    let head = String::from_utf8(out.stdout).unwrap().trim().to_string();
    assert_eq!(santa_commit(&s), Some(head.clone()));
    assert_eq!(santa_commit(&s.join("vectors").join("..")), Some(head));
    assert_eq!(santa_commit(&temp("not-git")), None);
}

#[test]
fn read_scope_refuses_what_conform_refuses() {
    let d = temp("scope");
    let p = d.join("runner.json");
    let scope = |j: Value| {
        fs::write(&p, j.to_string()).unwrap();
        read_scope(&p)
    };
    for bad in [
        json!({"version": "v6", "tiers": []}),
        json!({"version": "v6", "tiers": ["evil"]}),
        json!({"version": "v6", "tiers": ["eval", "eval"]}),
        json!({"version": "v6", "tiers": ["wire"], "kinds": ["Box", "Box"]}),
        json!({"version": "v6", "tiers": ["eval"], "kinds": ["Box"]}),
        json!({"version": "any", "tiers": ["eval"]}),
        json!({"version": "v6", "tiers": ["wire"], "kinds": []}),
        json!({"version": "v6", "tiers": ["wire"], "kinds": ["Boxes"]}),
        json!({"version": "v6", "tiers": ["eval"], "activations": false}),
        json!({"version": "v6", "tiers": ["eval"], "scripts": "false"}),
        json!({"version": "v6", "tiers": ["eval"], "script": false}),
    ] {
        assert!(scope(bad.clone()).is_err(), "accepted {bad}");
    }
    let bad_bool = scope(json!({"version": "v6", "tiers": ["eval"], "scripts": "false"})).unwrap_err();
    assert!(bad_bool.contains("not a boolean"), "{bad_bool}");
    assert!(scope(json!({"version": "v6", "tiers": ["eval"], "script": false})).unwrap_err().contains("unknown key"));
    let sc = scope(json!({"name": "x", "label": "x", "impl": null, "version": "v6", "tiers": ["eval", "wire"]})).unwrap();
    assert!(sc.cost && sc.activation && sc.scripts && sc.kinds.is_none());
    assert_eq!(sc.tiers, vec!["eval".to_string(), "wire".to_string()]);
    assert!(!scope(json!({"version": "v6", "tiers": ["eval"], "scripts": false})).unwrap().scripts);
}

#[test]
fn select_drops_script_rule_files_only_when_scripts_is_false() {
    let root = temp("select-scripts");
    let vectors = root.join("vectors");
    let write = |rel: &str, body: Value| {
        let p = vectors.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body.to_string()).unwrap();
    };
    let plain = "wire/v6/authored/a_plain.json";
    let script_true = "wire/v6/authored/b_script_true.json";
    let script_false = "wire/v6/authored/c_script_false.json";
    let both = "wire/v6/authored/d_both.json";
    write(plain, json!({"entries": [{"kind": "Box"}]}));
    write(script_true, json!({"script_rule": true, "entries": [{"kind": "Box"}]}));
    write(script_false, json!({"script_rule": false, "entries": [{"kind": "Box"}]}));
    write(both, json!({"activation_rule": true, "script_rule": true, "entries": [{"kind": "Box"}]}));
    let all = selection::discover(&vectors).unwrap();
    for (activation, scripts, want) in [
        (true, true, vec![plain, script_true, script_false, both]),
        (false, true, vec![plain, script_true, script_false]),
        (true, false, vec![plain, script_false]),
        (false, false, vec![plain, script_false]),
    ] {
        for kinds in [Value::Null, json!(["Box"])] {
            let mut j = json!({"version": "v6", "tiers": ["wire"], "activation": activation, "scripts": scripts});
            if !kinds.is_null() {
                j["kinds"] = kinds.clone();
            }
            let sc = parse_scope(&j).unwrap();
            let got: Vec<String> = selection::select(&all, &vectors, &sc).unwrap().into_iter().map(|f| f.rel).collect();
            let want: Vec<String> = want.iter().map(|s| (*s).to_string()).collect();
            assert_eq!(got, want, "activation={activation} scripts={scripts} kinds={kinds}");
        }
        let sc = parse_scope(&json!({
            "version": "v6", "tiers": ["wire"], "kinds": ["Constant"], "activation": activation, "scripts": scripts,
        }))
        .unwrap();
        assert!(selection::select(&all, &vectors, &sc).unwrap().is_empty());
    }
    let eval = "eval/v6/authored/e_eval.json";
    let non_bool = "wire/v6/authored/e_non_bool.json";
    write(eval, json!({"script_rule": true, "entries": []}));
    write(non_bool, json!({"script_rule": "true", "entries": [{"kind": "Box"}]}));
    let all = selection::discover(&vectors).unwrap();
    let sc = parse_scope(&json!({"version": "v6", "tiers": ["eval", "wire"], "scripts": false})).unwrap();
    let got: Vec<String> = selection::select(&all, &vectors, &sc).unwrap().into_iter().map(|f| f.rel).collect();
    assert_eq!(got, vec![eval, plain, script_false, non_bool]);
}

#[test]
fn the_selection_oracle_honours_script_rule() {
    let s = santa();
    let g = grading(&s);
    let doc = |selects: Value| {
        json!({
            "schema": "santa-oracle-selection/v1",
            "files": [
                {"path": "wire/v6/authored/plain.json", "kind": "Box"},
                {"path": "wire/v6/authored/ruled.json", "kind": "Box", "script_rule": true},
            ],
            "cases": [{
                "name": "wire-no-scripts-drops-script-rule-files",
                "scope": {"version": "v6", "tiers": ["wire"], "scripts": false},
                "selects": selects,
            }],
        })
    };
    let ok = temp("oracle-scripts-ok");
    fs::create_dir_all(ok.join("oracle")).unwrap();
    fs::write(ok.join("oracle/selection.json"), doc(json!(["wire/v6/authored/plain.json"])).to_string()).unwrap();
    oracle::check(&ok, &g).unwrap();

    let bad = temp("oracle-scripts-bad");
    fs::create_dir_all(bad.join("oracle")).unwrap();
    let wrong = json!(["wire/v6/authored/plain.json", "wire/v6/authored/ruled.json"]);
    fs::write(bad.join("oracle/selection.json"), doc(wrong).to_string()).unwrap();
    let e = oracle::check(&bad, &g).unwrap_err();
    assert!(e.contains("wire-no-scripts-drops-script-rule-files"), "{e}");
}
