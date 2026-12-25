//! Bloat rules: things that waste disk space, evaluation time or /boot space.
//!
//! None of them is a security problem, so they are all `Low` and
//! [`crate::report::security_score`] leaves them out.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

use serde_json::{Map, Value};

use super::{check_bool, wrong_type};
use crate::model::{Check, Outcome, Rule, Severity, FLAKE_LOCK};

pub fn rules() -> Vec<Rule> {
    vec![
        Rule {
            id: "BLOAT-001".to_string(),
            title: "Flake inputs do not bring their own copy of nixpkgs".to_string(),
            option_path: FLAKE_LOCK.to_string(),
            applies_if: None,
            severity: Severity::Low,
            rationale: "Every extra nixpkgs revision is downloaded and evaluated separately, and \
                        packages built from it pull in their own glibc and other libraries. \
                        Copies you list as direct inputs, such as stable next to unstable, are \
                        not reported."
                .to_string(),
            fix: "# In flake.nix, for each input named above:\n\
                  # inputs.<input>.inputs.nixpkgs.follows = \"nixpkgs\";\n\
                  # Keep the extra copy if you rely on that input's binary cache: with\n\
                  # another nixpkgs its packages are built locally."
                .to_string(),
            check: Check::One(check_nixpkgs_copies),
        },
        Rule {
            id: "BLOAT-002".to_string(),
            title: "Old system generations are deleted automatically".to_string(),
            option_path: "nix.gc".to_string(),
            applies_if: Some("nix.enable".to_string()),
            severity: Severity::Low,
            rationale: "Each rebuild keeps the previous system in /nix/store until its \
                        generation is deleted. Garbage collection alone does not delete \
                        generations; it needs --delete-older-than or -d."
                .to_string(),
            fix: "nix.gc.automatic = true;\n\
                  nix.gc.options = \"--delete-older-than 30d\";"
                .to_string(),
            check: Check::Two {
                other_path: "programs.nh.clean.enable".to_string(),
                check: check_generation_cleanup,
            },
        },
        Rule {
            id: "BLOAT-003".to_string(),
            title: "Identical files in the Nix store are deduplicated".to_string(),
            option_path: "nix.optimise.automatic".to_string(),
            applies_if: Some("nix.enable".to_string()),
            severity: Severity::Low,
            rationale: "Different versions of a package share many identical files. Optimising \
                        the store replaces the copies with hard links."
                .to_string(),
            fix: "nix.optimise.automatic = true;".to_string(),
            check: Check::Two {
                other_path: "nix.settings".to_string(),
                check: check_store_optimised,
            },
        },
        Rule {
            id: "BLOAT-004".to_string(),
            title: "systemd-boot keeps a limited number of generations".to_string(),
            option_path: "boot.loader.systemd-boot.configurationLimit".to_string(),
            applies_if: Some("boot.loader.systemd-boot.enable".to_string()),
            severity: Severity::Low,
            rationale: "systemd-boot copies kernels and initrds to the small EFI partition. \
                        Without a limit it can fill up, and then a rebuild cannot install the \
                        new system."
                .to_string(),
            fix: "boot.loader.systemd-boot.configurationLimit = 10;".to_string(),
            check: Check::One(check_boot_limit),
        },
        Rule {
            id: "BLOAT-005".to_string(),
            title: "Unused Docker data is pruned automatically".to_string(),
            option_path: "virtualisation.docker.autoPrune.enable".to_string(),
            applies_if: Some("virtualisation.docker.enable".to_string()),
            severity: Severity::Low,
            rationale: "Docker keeps old images, build cache and stopped containers until they \
                        are pruned. Nix garbage collection does not touch them."
                .to_string(),
            fix: "# This also deletes stopped containers, not only unused images.\n\
                  virtualisation.docker.autoPrune.enable = true;"
                .to_string(),
            check: Check::One(check_docker_prune),
        },
        Rule {
            id: "BLOAT-006".to_string(),
            title: "No package is installed in several versions".to_string(),
            option_path: "environment.systemPackages".to_string(),
            applies_if: None,
            severity: Severity::Low,
            rationale: "Each version takes its own space, and usually only one of them ends up \
                        in PATH. The second one often comes from another module or from an \
                        input with its own nixpkgs."
                .to_string(),
            fix: "# Remove the version you do not need from environment.systemPackages, or\n\
                  # use it only where it is needed, for example in a dev shell."
                .to_string(),
            check: Check::One(check_package_versions),
        },
        Rule {
            id: "BLOAT-007".to_string(),
            title: "The NixOS manual is not installed".to_string(),
            option_path: "documentation.nixos.enable".to_string(),
            applies_if: Some("documentation.enable".to_string()),
            severity: Severity::Low,
            rationale: "The manual is rebuilt whenever an option changes, and a server rarely \
                        needs it. Without it, nixos-help and `man configuration.nix` are gone; \
                        other man pages stay."
                .to_string(),
            fix: "documentation.nixos.enable = false;".to_string(),
            check: Check::One(check_nixos_manual),
        },
        Rule {
            id: "BLOAT-008".to_string(),
            title: "No graphical desktop is installed on a server".to_string(),
            option_path: "services.xserver.enable".to_string(),
            applies_if: None,
            severity: Severity::Low,
            rationale: "A display server brings in fonts, graphics drivers and many libraries \
                        that a server never uses."
                .to_string(),
            // Comments only: the generated module must never switch off the
            // desktop of someone who audited a workstation as a server.
            fix: "# If this is a workstation, audit it with --profile desktop.\n\
                  # Otherwise remove the desktop environment and the display manager."
                .to_string(),
            check: Check::Two {
                other_path: "services.displayManager.enable".to_string(),
                check: check_no_desktop,
            },
        },
    ]
}

/// `lock` is the content of `flake.lock`, or null when `lib.mkAuditCheck` was
/// called without `flakeLock`.
fn check_nixpkgs_copies(lock: &Value) -> Outcome {
    if lock.is_null() {
        return Outcome::NotApplicable("flakeLock was not passed to mkAuditCheck".to_string());
    }
    let (Some(nodes), Some(root)) = (lock["nodes"].as_object(), lock["root"].as_str()) else {
        return Outcome::Error("flake.lock: expected an object with nodes and root".to_string());
    };

    // Copies the flake asks for itself, including `nixpkgs.follows =
    // "app/nixpkgs"`, and the inputs that bring another one.
    let mut own: HashSet<String> = HashSet::new();
    if let Some(inputs) = nodes.get(root).and_then(|node| node["inputs"].as_object()) {
        own.extend(
            inputs
                .values()
                .filter_map(|target| resolve_input(nodes, root, target, 0))
                .filter_map(|name| nixpkgs_copy(nodes.get(name)?)),
        );
    }
    let mut from_inputs: Vec<(String, String)> = Vec::new();

    // Breadth first, so each input is named by its shortest path.
    let mut queue = VecDeque::from([(root.to_string(), String::new())]);
    let mut visited = HashSet::from([root.to_string()]);
    while let Some((name, path)) = queue.pop_front() {
        let Some(node) = nodes.get(&name) else {
            return Outcome::Error(format!("flake.lock: node {name:?} is missing"));
        };
        // A flake without inputs has no `inputs` attribute.
        let Some(inputs) = node["inputs"].as_object() else {
            continue;
        };
        for (input, target) in inputs {
            // A list instead of a name means `follows`: no copy of its own.
            let Some(target) = target.as_str() else {
                continue;
            };
            let input_path = if path.is_empty() {
                input.clone()
            } else {
                format!("{path}/{input}")
            };
            if name != root {
                if let Some(copy) = nodes.get(target).and_then(nixpkgs_copy) {
                    from_inputs.push((input_path.clone(), copy));
                }
            }
            if visited.insert(target.to_string()) {
                queue.push_back((target.to_string(), input_path));
            }
        }
    }

    let mut copies = own.clone();
    copies.extend(from_inputs.iter().map(|(_, copy)| copy.clone()));
    let extra: Vec<&str> = from_inputs
        .iter()
        .filter(|(_, copy)| !own.contains(copy))
        .map(|(path, _)| path.as_str())
        .collect();
    if copies.len() < 2 || extra.is_empty() {
        return Outcome::Pass;
    }
    Outcome::Fail(format!(
        "{} copies of nixpkgs are locked; extra ones come from {}",
        copies.len(),
        extra.join(", ")
    ))
}

/// The name of the node an input points to. A string is that name; a list is a
/// `follows` path that starts at the root and can lead to another `follows`.
fn resolve_input<'a>(
    nodes: &'a Map<String, Value>,
    root: &'a str,
    target: &'a Value,
    depth: usize,
) -> Option<&'a str> {
    // Nix rejects circular `follows`; do not loop if a lock file has one.
    if depth > 8 {
        return None;
    }
    let Some(path) = target.as_array() else {
        return target.as_str();
    };
    let mut name = root;
    for part in path {
        let next = nodes.get(name)?["inputs"].get(part.as_str()?)?;
        name = resolve_input(nodes, root, next, depth + 1)?;
    }
    Some(name)
}

/// What identifies the source of a nixpkgs node, or `None` for other inputs.
/// The small `nixpkgs.lib` repository is not nixpkgs.
fn nixpkgs_copy(node: &Value) -> Option<String> {
    let locked = &node["locked"];
    let text = |key: &str| locked[key].as_str().unwrap_or_default().to_lowercase();
    let by_repo = text("owner") == "nixos" && text("repo") == "nixpkgs";
    let url = text("url");
    let by_url = url.contains("nixos/nixpkgs")
        || url.contains("channels.nixos.org/")
        || url.contains("releases.nixos.org/nixos/")
        || url.contains("releases.nixos.org/nixpkgs/");
    if !by_repo && !by_url {
        return None;
    }
    // Equal hashes share one store path, however they were fetched.
    let id = locked["narHash"].as_str().or(locked["rev"].as_str());
    Some(id.unwrap_or(&url).to_string())
}

/// `gc` is `{ automatic, options }`, see `projection_expr` in the loader.
fn check_generation_cleanup(gc: &Value, nh_clean: &Value) -> Outcome {
    let Some(nh_clean) = nh_clean.as_bool() else {
        return wrong_type("programs.nh.clean.enable", "a boolean", nh_clean);
    };
    let (Some(automatic), Some(options)) = (gc["automatic"].as_bool(), gc["options"].as_str())
    else {
        return wrong_type("nix.gc", "automatic and options", gc);
    };
    if nh_clean {
        return Outcome::Pass;
    }
    if !automatic {
        return Outcome::Fail("nix.gc.automatic is false".to_string());
    }
    let deletes_generations = options.split_whitespace().any(|option| {
        option == "-d" || option == "--delete-old" || option == "--delete-older-than"
    });
    if deletes_generations {
        Outcome::Pass
    } else {
        Outcome::Fail(format!(
            "nix.gc.options is {options:?}, which keeps every old generation"
        ))
    }
}

fn check_store_optimised(automatic: &Value, settings: &Value) -> Outcome {
    let Some(automatic) = automatic.as_bool() else {
        return wrong_type("nix.optimise.automatic", "a boolean", automatic);
    };
    let Some(settings) = settings.as_object() else {
        return wrong_type("nix.settings", "an object", settings);
    };
    // Nix leaves this off when it is not set.
    let on_write = match settings.get("auto-optimise-store") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(value)) => *value,
        Some(other) => {
            return wrong_type("nix.settings.auto-optimise-store", "a boolean", other);
        }
    };
    if automatic || on_write {
        Outcome::Pass
    } else {
        Outcome::Fail(
            "nix.optimise.automatic and nix.settings.auto-optimise-store are both off".to_string(),
        )
    }
}

fn check_boot_limit(value: &Value) -> Outcome {
    let name = "boot.loader.systemd-boot.configurationLimit";
    match value {
        Value::Null => Outcome::Fail(format!("{name} is not set")),
        // NixOS passes 0 on as "no limit".
        _ => match value.as_u64() {
            Some(0) => Outcome::Fail(format!("{name} is 0, which means no limit")),
            Some(_) => Outcome::Pass,
            None => wrong_type(name, "a number or null", value),
        },
    }
}

fn check_docker_prune(value: &Value) -> Outcome {
    check_bool("virtualisation.docker.autoPrune.enable", value, true)
}

/// `packages` is a list of `{ pname, version }`, see `projection_expr` in the
/// loader.
fn check_package_versions(packages: &Value) -> Outcome {
    let name = "environment.systemPackages";
    let Some(packages) = packages.as_array() else {
        return wrong_type(name, "a list", packages);
    };
    let mut versions: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for package in packages {
        let (Some(pname), Some(version)) = (field(package, "pname"), field(package, "version"))
        else {
            return wrong_type(name, "packages with pname and version", package);
        };
        // Generated wrappers and scripts often have no version.
        if !pname.is_empty() && !version.is_empty() {
            versions.entry(pname).or_default().insert(version);
        }
    }
    let repeated: Vec<String> = versions
        .into_iter()
        .filter(|(_, versions)| versions.len() > 1)
        .map(|(pname, versions)| {
            let versions: Vec<&str> = versions.into_iter().collect();
            format!("{pname} ({})", versions.join(", "))
        })
        .collect();
    if repeated.is_empty() {
        Outcome::Pass
    } else {
        Outcome::Fail(format!("several versions of {}", repeated.join("; ")))
    }
}

/// A text field of a package. Null counts as empty, since some packages set
/// `version = null`.
fn field<'a>(package: &'a Value, key: &str) -> Option<&'a str> {
    match package.get(key)? {
        Value::Null => Some(""),
        value => value.as_str(),
    }
}

fn check_nixos_manual(value: &Value) -> Outcome {
    check_bool("documentation.nixos.enable", value, false)
}

fn check_no_desktop(xserver: &Value, display_manager: &Value) -> Outcome {
    // Wayland desktops can leave xserver off but still use a display manager.
    match check_bool("services.xserver.enable", xserver, false) {
        Outcome::Pass => check_bool("services.displayManager.enable", display_manager, false),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn nixpkgs(hash: &str) -> Value {
        json!({ "locked": { "type": "github", "owner": "NixOS", "repo": "nixpkgs", "narHash": hash } })
    }

    fn lock(nodes: Value) -> Value {
        json!({ "version": 7, "root": "root", "nodes": nodes })
    }

    #[test]
    fn a_flake_with_one_nixpkgs_or_no_inputs_passes() {
        assert_eq!(
            check_nixpkgs_copies(&lock(json!({ "root": {} }))),
            Outcome::Pass
        );
        let follows = lock(json!({
            "root": { "inputs": { "nixpkgs": "nixpkgs", "hm": "hm" } },
            "hm": { "inputs": { "nixpkgs": ["nixpkgs"] } },
            "nixpkgs": nixpkgs("a"),
        }));
        assert_eq!(check_nixpkgs_copies(&follows), Outcome::Pass);
    }

    #[test]
    fn a_nixpkgs_brought_in_by_an_input_fails_and_is_named() {
        let value = lock(json!({
            "root": { "inputs": { "nixpkgs": "nixpkgs_3", "app": "app" } },
            "app": { "inputs": { "nixpkgs": "nixpkgs", "dep": "dep" } },
            "dep": { "inputs": { "nixpkgs": "nixpkgs_2" } },
            "nixpkgs": nixpkgs("a"),
            "nixpkgs_2": nixpkgs("b"),
            "nixpkgs_3": nixpkgs("c"),
        }));
        assert_eq!(
            check_nixpkgs_copies(&value),
            Outcome::Fail(
                "3 copies of nixpkgs are locked; extra ones come from app/nixpkgs, app/dep/nixpkgs"
                    .to_string()
            )
        );
    }

    #[test]
    fn direct_copies_and_equal_hashes_are_not_extra() {
        let value = lock(json!({
            "root": { "inputs": { "nixpkgs": "nixpkgs", "stable": "stable", "app": "app" } },
            "app": { "inputs": { "nixpkgs": "same", "lib": "lib" } },
            "nixpkgs": nixpkgs("a"),
            "stable": nixpkgs("b"),
            "same": { "locked": { "type": "tarball", "url": "https://channels.nixos.org/x.tar.xz", "narHash": "a" } },
            "lib": { "locked": { "owner": "nix-community", "repo": "nixpkgs.lib", "narHash": "c" } },
        }));
        assert_eq!(check_nixpkgs_copies(&value), Outcome::Pass);
    }

    #[test]
    fn a_copy_the_flake_itself_follows_is_not_extra() {
        let mut value = lock(json!({
            "root": { "inputs": { "nixpkgs": ["app", "nixpkgs"], "stable": "stable", "app": "app" } },
            "app": { "inputs": { "nixpkgs": ["app", "dep", "nixpkgs"], "dep": "dep" } },
            "dep": { "inputs": { "nixpkgs": "nixpkgs" } },
            "nixpkgs": nixpkgs("a"),
            "stable": nixpkgs("b"),
        }));
        assert_eq!(check_nixpkgs_copies(&value), Outcome::Pass);

        // Circular `follows` must not hang.
        value["nodes"]["app"]["inputs"]["nixpkgs"] = json!(["nixpkgs"]);
        assert!(matches!(check_nixpkgs_copies(&value), Outcome::Fail(_)));
    }

    #[test]
    fn only_nixpkgs_tarballs_count_as_nixpkgs() {
        for (url, is_nixpkgs) in [
            (
                "https://releases.nixos.org/nixos/unstable/nixos-26.05/nixexprs.tar.xz",
                true,
            ),
            (
                "https://releases.nixos.org/nixpkgs/nixpkgs-26.05/nixexprs.tar.xz",
                true,
            ),
            (
                "https://github.com/NixOS/nixpkgs/archive/master.tar.gz",
                true,
            ),
            (
                "https://releases.nixos.org/nix/nix-2.30.0/nix-2.30.0.tar.xz",
                false,
            ),
        ] {
            let node = json!({ "locked": { "type": "tarball", "url": url, "narHash": "a" } });
            assert_eq!(nixpkgs_copy(&node).is_some(), is_nixpkgs, "{url}");
        }
    }

    #[test]
    fn a_cycle_in_the_lock_file_ends() {
        let value = lock(json!({
            "root": { "inputs": { "a": "a" } },
            "a": { "inputs": { "b": "b" } },
            "b": { "inputs": { "a": "a" } },
        }));
        assert_eq!(check_nixpkgs_copies(&value), Outcome::Pass);
    }

    #[test]
    fn a_missing_or_malformed_lock_file_never_passes() {
        assert!(matches!(
            check_nixpkgs_copies(&json!(null)),
            Outcome::NotApplicable(_)
        ));
        for value in [
            json!([]),
            json!({}),
            json!({ "nodes": {}, "root": "root" }),
            lock(json!({ "root": { "inputs": { "a": "gone" } } })),
        ] {
            assert!(
                matches!(check_nixpkgs_copies(&value), Outcome::Error(_)),
                "{value}"
            );
        }
    }

    #[test]
    fn garbage_collection_must_delete_generations() {
        let gc =
            |automatic: bool, options: &str| json!({ "automatic": automatic, "options": options });
        let off = json!(false);
        for options in ["-d", "--delete-old", "--delete-older-than 14d"] {
            assert_eq!(
                check_generation_cleanup(&gc(true, options), &off),
                Outcome::Pass
            );
        }
        assert_eq!(
            check_generation_cleanup(&gc(true, ""), &off),
            Outcome::Fail("nix.gc.options is \"\", which keeps every old generation".to_string())
        );
        assert_eq!(
            check_generation_cleanup(&gc(false, "-d"), &off),
            Outcome::Fail("nix.gc.automatic is false".to_string())
        );
        assert_eq!(
            check_generation_cleanup(&gc(false, ""), &json!(true)),
            Outcome::Pass
        );
        assert!(matches!(
            check_generation_cleanup(&json!({}), &json!(true)),
            Outcome::Error(_)
        ));
        assert!(matches!(
            check_generation_cleanup(&gc(true, "-d"), &json!(null)),
            Outcome::Error(_)
        ));
    }

    #[test]
    fn either_way_of_optimising_the_store_passes() {
        let off = json!(false);
        let on_write = json!({ "auto-optimise-store": true });
        assert_eq!(check_store_optimised(&off, &on_write), Outcome::Pass);
        assert_eq!(
            check_store_optimised(&json!(true), &json!({})),
            Outcome::Pass
        );
        assert!(matches!(
            check_store_optimised(&off, &json!({})),
            Outcome::Fail(_)
        ));
        assert!(matches!(
            check_store_optimised(&off, &json!({ "auto-optimise-store": "true" })),
            Outcome::Error(_)
        ));
        assert!(matches!(
            check_store_optimised(&json!(null), &on_write),
            Outcome::Error(_)
        ));
    }

    #[test]
    fn boot_limit_must_be_a_positive_number() {
        assert_eq!(check_boot_limit(&json!(10)), Outcome::Pass);
        assert!(matches!(check_boot_limit(&json!(null)), Outcome::Fail(_)));
        assert!(matches!(check_boot_limit(&json!(0)), Outcome::Fail(_)));
        assert!(matches!(check_boot_limit(&json!("10")), Outcome::Error(_)));
    }

    #[test]
    fn only_different_versions_of_one_package_count() {
        let package = |pname: &str, version: &str| json!({ "pname": pname, "version": version });
        let same = json!([
            package("git", "2.50"),
            package("git", "2.50"),
            package("script", ""),
            package("script", "1"),
            json!({ "pname": "script", "version": null }),
        ]);
        assert_eq!(check_package_versions(&same), Outcome::Pass);

        let different = json!([package("openjdk", "25"), package("openjdk", "21")]);
        assert_eq!(
            check_package_versions(&different),
            Outcome::Fail("several versions of openjdk (21, 25)".to_string())
        );
        assert!(matches!(
            check_package_versions(&json!(["git"])),
            Outcome::Error(_)
        ));
        assert!(matches!(
            check_package_versions(&json!(null)),
            Outcome::Error(_)
        ));
    }

    #[test]
    fn a_wayland_desktop_without_xserver_is_still_a_desktop() {
        let (on, off) = (json!(true), json!(false));
        assert_eq!(check_no_desktop(&off, &off), Outcome::Pass);
        assert_eq!(
            check_no_desktop(&off, &on),
            Outcome::Fail("services.displayManager.enable is true".to_string())
        );
        assert!(matches!(check_no_desktop(&on, &off), Outcome::Fail(_)));
        assert!(matches!(
            check_no_desktop(&off, &json!(null)),
            Outcome::Error(_)
        ));
    }
}
