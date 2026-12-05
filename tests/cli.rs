//! The `fswitch` binary from the outside: what it prints and what it exits with.

#[allow(dead_code)]
mod common;

use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::{env, fs};

use fswitch::ntfs_core::{AttrType, MemReader};
use serde_json::Value;

use crate::common::{
    CLUSTER, LABEL, RECORD, ROOT, attribute_offset, cloud, directory_record, file_name,
    file_record, file_ref, first_run, fresh, install, mark, mark_bad, mkntfs, named, non_resident,
    ntfscp, open, pattern, populated, record_offset, resident, rewrite, small_file,
    standard_information, stream_offset, write,
};

const OK: i32 = 0;
const WARNINGS: i32 = 1;
const CORRUPTION: i32 = 2;
const REFUSED: i32 = 3;

fn scratch(name: &str) -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join(name)
}

/// Runs `fswitch` and returns its exit code, standard output and standard error.
fn fswitch(args: &[&str]) -> (i32, String, String) {
    let run = Command::new(env!("CARGO_BIN_EXE_fswitch"))
        .args(args)
        .output();
    let Output {
        status,
        stdout,
        stderr,
    } = run.unwrap();
    let text = |bytes| String::from_utf8(bytes).unwrap();
    (status.code().unwrap(), text(stdout), text(stderr))
}

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|error| panic!("{error} in {text}"))
}

#[test]
fn answers_for_a_sound_volume_in_text_and_json() {
    let image = scratch("cli-sound.img");
    let fixture = populated(&image);
    let image = image.to_str().unwrap();

    let (code, stdout, _) = fswitch(&["info", image, "--json"]);
    let info = json(&stdout);
    assert_eq!(code, OK);
    assert_eq!(info["label"], LABEL);
    assert_eq!(info["cluster_size"], CLUSTER);
    assert_eq!(info["dirty"], false);
    assert_eq!(info["logfile"], "empty");
    let (code, stdout, _) = fswitch(&["info", image]);
    assert_eq!(code, OK);
    assert!(stdout.contains("Cluster size      4096 bytes"), "{stdout}");

    // A stream that only stands in a conversion's way is nothing wrong with the volume.
    let (code, stdout, _) = fswitch(&["audit", image]);
    assert_eq!(code, OK, "{stdout}");
    assert!(stdout.contains("0 corruptions, 0 warnings, 1 conversion blocker"));
    let (code, stdout, _) = fswitch(&["audit", "--json", image]);
    assert_eq!(code, OK);
    assert_eq!(json(&stdout)["findings"][0]["kind"], "unsupported");

    // One JSON document per line.
    let (code, stdout, _) = fswitch(&["find", image, "--ext", "txt", "--json"]);
    assert_eq!(code, OK);
    let paths: Vec<_> = stdout
        .lines()
        .map(|line| json(line)["path"].clone())
        .collect();
    assert_eq!(
        paths,
        ["/small.txt", "/docs/note.txt", "/docs/sub/deep.txt"]
    );
    let (_, stdout, _) = fswitch(&["find", image, "--type", "dir", "--name", "S*"]);
    assert_eq!(stdout, "/docs/sub\n");
    let (_, stdout, _) = fswitch(&["find", image, "--name", "S*", "--case-sensitive"]);
    assert_eq!(stdout, "");
    let sized = [
        "find",
        image,
        "--min-size",
        "121",
        "--max-size",
        "300000",
        "--name",
        "*.bin",
    ];
    let (_, stdout, _) = fswitch(&sized);
    assert_eq!(stdout, "/big.bin\n/docs/link.bin\n");
    // ntfs-3g stamped what it wrote; the records built by hand date from 1601.
    let dated = |flag: &str, time: &str| {
        let (code, stdout, stderr) = fswitch(&["find", image, "--name", "*.txt", flag, time]);
        assert_eq!(code, OK, "{stderr}");
        stdout
    };
    let old = "/docs/note.txt\n/docs/sub/deep.txt\n";
    assert_eq!(dated("--modified-before", "1601-01-02"), old);
    assert_eq!(dated("--modified-before", "1601-01-01T00:00:00Z"), "");
    assert_eq!(
        dated("--modified-after", "2020-01-01T00:00:00Z"),
        "/small.txt\n"
    );
    let (code, _, stderr) = fswitch(&["find", image, "--modified-after", "yesterday"]);
    assert_eq!(code, REFUSED);
    assert!(stderr.contains("YYYY-MM-DD"), "{stderr}");

    let (code, stdout, _) = fswitch(&["du", image, "--max-depth", "0", "--json"]);
    assert_eq!(code, OK);
    let usage = json(&stdout);
    assert_eq!(usage.as_array().unwrap().len(), 1);
    assert_eq!(
        (&usage[0]["path"], &usage[0]["files"]),
        (&json("\"/\""), &json("5"))
    );
    let (_, stdout, _) = fswitch(&["du", image]);
    assert_eq!(stdout.lines().count(), 4, "a heading and three directories");

    let (code, stdout, _) = fswitch(&["inspect", image, "#16", "--json"]);
    assert_eq!(code, OK);
    assert_eq!(json(&stdout)["paths"][0], "/docs/note.txt");
    let (code, stdout, _) = fswitch(&["inspect", image, "/docs/note.txt"]);
    assert_eq!(code, OK);
    assert!(
        stdout.starts_with("Record 16, sequence 1: file with 1 hard link\n  offset      byte "),
        "{stdout}"
    );
    let (code, _, stderr) = fswitch(&["inspect", image, "/docs/nothing"]);
    assert_eq!(code, REFUSED);
    assert!(stderr.contains("/docs/nothing"), "{stderr}");

    let out = scratch("cli-sound-out");
    let _ = fs::remove_dir_all(&out);
    let salvage = ["salvage", image, "--json", "--out", out.to_str().unwrap()];
    let (code, stdout, _) = fswitch(&salvage);
    assert_eq!(code, OK);
    assert_eq!(json(&stdout)["files"], 6);
    for (path, contents) in &fixture.files {
        assert!(
            fs::read(out.join(&path[1..])).unwrap() == *contents,
            "{path}"
        );
    }
    // Nothing is extracted over what is there already.
    let (code, _, stderr) = fswitch(&salvage);
    assert_eq!(code, REFUSED);
    assert!(stderr.contains("is not empty"), "{stderr}");
}

#[test]
fn audit_exit_code_tells_damage_from_inconsistency() {
    let image = scratch("cli-damaged.img");
    let mut fixture = populated(&image);
    let model = open(&fixture.volume);
    let image = image.to_str().unwrap();

    // A cluster that $Bitmap has allocated to nothing costs no data.
    let bitmap = stream_offset(&model, 6, AttrType::DATA, "");
    let free = model.bitmap.as_ref().unwrap().free_extents().last();
    let leaked = free.unwrap().start as usize;
    fixture.volume.0[bitmap + leaked / 8] |= 1 << (leaked % 8);
    fs::write(image, &fixture.volume.0).unwrap();
    let (code, stdout, _) = fswitch(&["audit", image]);
    assert_eq!(code, WARNINGS, "{stdout}");
    let unowned = format!("clusters {leaked}..{} are allocated in $Bitmap", leaked + 1);
    assert!(stdout.contains(&unowned), "{stdout}");

    // Two files in the same clusters do.
    let big = named(&model, "big.bin").record;
    let stolen = first_run(&model, big, AttrType::DATA, "").start + 10;
    let size = 4 * CLUSTER as u64;
    let attributes = [
        standard_information(),
        file_name(file_ref(ROOT, 5), "thief.bin"),
        non_resident(0x80, &[(Some(stolen), 4)], size, size),
    ];
    install(
        &mut fixture.volume,
        &model,
        &file_record(19, 0, &attributes),
    );
    fs::write(image, &fixture.volume.0).unwrap();
    let (code, stdout, _) = fswitch(&["audit", image]);
    assert_eq!(code, CORRUPTION, "{stdout}");
    let claimed = format!(
        "clusters {stolen}..{} are claimed by both /big.bin (record {big}, $DATA) and \
         /thief.bin (record 19, $DATA)",
        stolen + 4
    );
    assert!(stdout.contains(&claimed), "{stdout}");
    let (code, stdout, _) = fswitch(&["audit", image, "--json"]);
    assert_eq!(code, CORRUPTION);
    assert_eq!(json(&stdout)["summary"]["cross_linked_clusters"], 4);

    // Nor is a volume whose $MFT is lost in both copies anything but damaged, to an audit.
    for record in [
        record_offset(&model, 0),
        model.boot.mft_mirr_lcn as usize * CLUSTER,
    ] {
        fixture.volume.0[record + 510] ^= 0xFF;
    }
    fs::write(image, &fixture.volume.0).unwrap();
    let (code, stdout, stderr) = fswitch(&["audit", image]);
    assert_eq!((code, stdout.as_str()), (CORRUPTION, ""));
    assert!(stderr.contains("cannot bootstrap $MFT"), "{stderr}");
    let (code, ..) = fswitch(&["info", image]);
    assert_eq!(code, REFUSED);

    // Nor is one that its device holds only half of.
    fs::write(image, &fixture.volume.0[..fixture.volume.0.len() / 2]).unwrap();
    let (code, stdout, stderr) = fswitch(&["audit", image]);
    assert_eq!((code, stdout.as_str()), (CORRUPTION, ""));
    assert!(stderr.contains("its device holds only"), "{stderr}");
}

#[test]
fn a_cloud_file_that_is_partly_elsewhere_is_salvaged_in_part() {
    let image = scratch("cli-cloud.img");
    let mut volume = common::fresh(&image);
    let model = open(&volume);
    // Four clusters, of which OneDrive has brought down the first.
    let free = model.bitmap.as_ref().unwrap().free_extents().last();
    let free = free.unwrap().start;
    let local = pattern(9, CLUSTER);
    write(&mut volume, free as usize * CLUSTER, &local);
    let size = 4 * CLUSTER as u64;
    let attributes = [
        standard_information(),
        file_name(file_ref(ROOT, 5), "partial.bin"),
        non_resident(0x80, &[(Some(free), 1), (None, 3)], size, size),
        cloud(),
    ];
    install(&mut volume, &model, &file_record(16, 0, &attributes));
    fs::write(&image, &volume.0).unwrap();

    let out = scratch("cli-cloud-out");
    let _ = fs::remove_dir_all(&out);
    let args = ["salvage", image.to_str().unwrap(), "--json", "--out"];
    let (code, stdout, stderr) = fswitch(&[&args[..], &[out.to_str().unwrap()]].concat());
    // What is on the volume is rescued, and the rest is not passed off as the zeroes of a hole.
    assert_eq!((code, stderr.as_str()), (WARNINGS, ""));
    let offline = serde_json::json!([
        { "path": "partial.bin", "offset": CLUSTER, "len": 3 * CLUSTER }
    ]);
    assert_eq!(json(&stdout)["bad_ranges"], offline);
    let expected = [&local[..], &vec![0; 3 * CLUSTER]].concat();
    assert!(fs::read(out.join("partial.bin")).unwrap() == expected);
}

#[test]
fn a_reader_that_hangs_up_is_no_failure() {
    // Enough files with names long enough for the listing to outgrow the buffer that it is
    // written through, so that the pipe is found closed in the middle of a JSON document.
    let image = scratch("cli-pipe.img");
    let mut volume = common::fresh(&image);
    let model = open(&volume);
    let (long, directory) = ("\u{20AC}".repeat(255), file_ref(16, 1));
    let record = directory_record(directory, file_ref(ROOT, 5), &long, &[]);
    install(&mut volume, &model, &record);
    for number in 17..24 {
        let record = small_file(number, directory, &long, b"");
        install(&mut volume, &model, &record);
    }
    fs::write(&image, &volume.0).unwrap();

    let mut find = Command::new(env!("CARGO_BIN_EXE_fswitch"));
    find.args(["find", image.to_str().unwrap(), "--json"]);
    let child = find.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn();
    let mut child = child.unwrap();
    drop(child.stdout.take());
    let Output { status, stderr, .. } = child.wait_with_output().unwrap();
    assert_eq!((status.code(), &stderr[..]), (Some(OK), &b""[..]));
}

#[test]
fn refuses_what_it_cannot_work_with() {
    let image = |name: &str, at: usize, signature: &[u8]| {
        let mut image = vec![0; 4096];
        image[at..at + signature.len()].copy_from_slice(signature);
        let path = scratch(name);
        fs::write(&path, image).unwrap();
        path.to_str().unwrap().to_string()
    };
    let refused = |args: &[&str], reason: &str| {
        let (code, stdout, stderr) = fswitch(args);
        assert_eq!((code, stdout.as_str()), (REFUSED, ""), "{args:?}");
        assert!(stderr.contains(reason), "{args:?}: {stderr}");
    };

    let bitlocker = image("cli-bitlocker.img", 3, b"-FVE-FS-");
    refused(&["info", &bitlocker], "BitLocker-encrypted");
    let ext4 = image("cli-ext4.img", 1080, &[0x53, 0xEF]);
    refused(&["audit", &ext4], "found ext2, ext3 or ext4");
    // The boot sector that mkfs.ext4 left of the NTFS volume it formatted over.
    let mut both = fs::read(&ext4).unwrap();
    both[3..11].copy_from_slice(b"NTFS    ");
    both[510..512].copy_from_slice(&[0x55, 0xAA]);
    fs::write(&ext4, both).unwrap();
    refused(&["audit", &ext4], "both ntfs and ext2, ext3 or ext4");
    let blank = image("cli-blank.img", 0, &[]);
    refused(&["find", &blank], "found no filesystem");
    // Told what to expect, it takes the engine's word for what is there instead.
    refused(&["find", &blank, "--from", "ntfs"], "not an NTFS volume");
    refused(&["du", "/nonexistent/device"], "No such file");

    // A command line that cannot be followed is refused the same way, unlike a question
    // about the command line.
    refused(&["frobnicate", &blank], "unrecognized subcommand");
    refused(&["inspect", &blank], "required arguments");
    refused(&["info", &blank, "--from", "ext4"], "invalid value");
    let (code, stdout, _) = fswitch(&["salvage", "--help"]);
    assert_eq!(code, OK);
    assert!(stdout.contains("--skip-bad-sectors"), "{stdout}");
}

#[test]
fn help_says_how_every_command_is_used() {
    // The help of `fswitch` itself says what there is to type for each of its commands, and
    // for each step of a conversion: all but the options, which the help of each lists.
    let steps = ["plan", "run", "rollback", "recover", "finalize"];
    let steps = steps.map(|step| format!("fswitch migrate {step} [OPTIONS] <DEVICE>\n"));
    let commands = [
        "fswitch info [OPTIONS] <DEVICE>\n",
        "fswitch audit [OPTIONS] <DEVICE>\n",
        "fswitch find [OPTIONS] <DEVICE>\n",
        "fswitch du [OPTIONS] <DEVICE>\n",
        "fswitch inspect [OPTIONS] <DEVICE> <TARGET>\n",
        "fswitch salvage [OPTIONS] --out <DIR> <DEVICE>\n",
    ];
    for flag in ["--help", "-h"] {
        let (code, stdout, stderr) = fswitch(&[flag]);
        assert_eq!((code, stderr.as_str()), (OK, ""));
        let usages = commands
            .iter()
            .copied()
            .chain(steps.iter().map(String::as_str));
        for usage in usages {
            assert!(stdout.contains(usage), "{usage}{stdout}");
        }
        // What every command is, it says as before, and where the options are.
        assert!(stdout.contains("\n  salvage  Copy every file"), "{stdout}");
        assert!(stdout.contains("`fswitch <COMMAND> --help`"), "{stdout}");
        // Asking for help is no command of its own to learn the usage of.
        assert!(!stdout.contains("fswitch help "), "{stdout}");
    }
    // The help of a conversion says the same of its steps, and of nothing else.
    let (code, stdout, _) = fswitch(&["migrate", "--help"]);
    assert_eq!(code, OK);
    assert!(steps.iter().all(|step| stdout.contains(step)), "{stdout}");
    assert!(!stdout.contains("fswitch info"), "{stdout}");
    assert!(
        stdout.contains("`fswitch migrate <COMMAND> --help`"),
        "{stdout}"
    );
    // A command is told what it takes, as it always was, and one that is none is told
    // what there is.
    let (code, stdout, _) = fswitch(&["migrate", "finalize", "--help"]);
    assert_eq!(code, OK);
    let usage = "Usage: fswitch migrate finalize [OPTIONS] <DEVICE>\n";
    assert!(
        stdout.contains(usage) && stdout.contains("--htree"),
        "{stdout}"
    );
    let (code, _, stderr) = fswitch(&["frobnicate"]);
    assert_eq!(code, REFUSED);
    assert!(stderr.contains(&steps[1]), "{stderr}");
    // Every option says what it is for.
    let (_, stdout, _) = fswitch(&["find", "--help"]);
    for option in ["--min-size <BYTES>", "--max-size <BYTES>", "--type <KIND>"] {
        let said = stdout.split_once(option).unwrap().1.trim_start();
        assert!(said.starts_with("Keep "), "{option}: {stdout}");
    }
}

/// Runs `fswitch migrate plan --json` and returns its exit code with what each refusal is about.
fn plan(image: &Path, flags: &[&str]) -> (i32, Vec<String>) {
    let args = ["migrate", "plan", image.to_str().unwrap(), "--json"];
    let (code, stdout, _) = fswitch(&[&args, flags].concat());
    let report = json(&stdout);
    assert_eq!(report["eligible"], code == OK, "{stdout}");
    let refusals = report["refusals"].as_array().unwrap().iter();
    // What it is about a file says more than that it is about files.
    let about = refusals.map(|refusal| refusal.get("blocker").unwrap_or(&refusal["kind"]));
    let about = about.map(|about| about.as_str().unwrap().into());
    (code, about.collect())
}

#[test]
fn plans_a_conversion_and_says_what_it_costs() {
    let path = scratch("cli-plan.img");
    let fixture = populated(&path);
    let image = path.to_str().unwrap();

    // The stream `tag` of big.bin is not one that browsers leave behind.
    let refused = (REFUSED, vec!["alternate_stream".to_string()]);
    assert_eq!(plan(&path, &[]), refused);
    assert_eq!(plan(&path, &["--drop-zone-identifier"]), refused);
    let (code, stdout, _) = fswitch(&["migrate", "plan", image]);
    assert_eq!(code, REFUSED);
    let lines = "refused    files with alternate data streams; --drop-ads leaves the streams \
                 out: 1: /big.bin\nnot eligible for conversion to ext4: 1 refusal\n";
    assert_eq!(stdout, lines);

    let (code, stdout, _) = fswitch(&["migrate", "plan", image, "--drop-ads", "--json"]);
    let report = json(&stdout);
    assert_eq!((code, &report["eligible"]), (OK, &json("true")));
    assert_eq!(report["target"], "ext4");
    let budget = &report["budget"];
    assert_eq!(
        (&budget["total_blocks"], &budget["block_groups"]),
        (&json("4095"), &json("1"))
    );
    // The three files that NTFS keeps in their records take a block each.
    assert_eq!(budget["bytes_relocated"], 3 * 4096);
    assert_eq!(
        budget["warnings"][0],
        "alternate data streams that are left out: 1: /big.bin:tag"
    );
    let owned = [
        "--to", "ext4", "--uid", "1000", "--gid", "1000", "--umask", "077",
    ];
    let args = [&["migrate", "plan", image, "--drop-ads"], &owned[..]].concat();
    let (code, stdout, _) = fswitch(&args);
    assert_eq!(code, OK);
    assert!(
        stdout.starts_with("warning    alternate data streams"),
        "{stdout}"
    );
    assert!(
        stdout.ends_with("\neligible for conversion to ext4\n"),
        "{stdout}"
    );
    // A plan is all that there is: the volume is as it was.
    assert!(fs::read(&path).unwrap() == fixture.volume.0);

    let (code, _, stderr) = fswitch(&["migrate", "plan", image, "--to", "btrfs"]);
    assert_eq!(code, REFUSED);
    assert!(stderr.contains("invalid value 'btrfs'"), "{stderr}");
    let (code, _, stderr) = fswitch(&["migrate", "plan", image, "--umask", "888"]);
    assert_eq!(code, REFUSED);
    assert!(stderr.contains("permission bits in octal"), "{stderr}");
}

#[test]
fn refuses_to_plan_for_what_a_conversion_cannot_carry_over() {
    let scenario = |name: &str| scratch(&format!("cli-plan-{name}.img"));
    let refused = |about: &[&str]| (REFUSED, about.iter().map(|&about| about.into()).collect());
    let eligible = (OK, Vec::new());

    // Flagged dirty, in $MFT and in $MFTMirr alike.
    let image = scenario("dirty");
    let mut volume = fresh(&image);
    let model = open(&volume);
    let mirror = model.boot.mft_mirr_lcn as usize * CLUSTER + 3 * RECORD;
    for record in [record_offset(&model, 3), mirror] {
        let attribute = attribute_offset(&volume, record, 0x70);
        let flags = attribute + usize::from(volume.0[attribute + 20]) + 10;
        volume.0[flags] |= 0x01;
    }
    fs::write(&image, &volume.0).unwrap();
    assert_eq!(plan(&image, &[]), refused(&["dirty"]));

    // Everything in the way is listed at once: Windows is hibernated, and one name takes
    // 258 bytes in UTF-8.
    let image = scenario("hibernated");
    mkntfs(&image, CLUSTER, false);
    ntfscp(&image, &"\u{20AC}".repeat(86), None, b"");
    // Not even ntfs-3g touches the volume after this.
    ntfscp(&image, "hiberfil.sys", None, b"HIBR and a memory image");
    assert_eq!(plan(&image, &[]), refused(&["hibernated", "name"]));

    let image = scenario("compressed");
    mkntfs(&image, CLUSTER, true);
    ntfscp(&image, "packed.txt", None, &b"squeezed ".repeat(20_000));
    // A name that the conversion needs in the root directory is taken.
    ntfscp(&image, "lost+found", None, b"");
    let both = refused(&["compressed", "reserved_name"]);
    assert_eq!(plan(&image, &[]), both);

    let image = scenario("clusters");
    mkntfs(&image, 1024, false);
    assert_eq!(plan(&image, &[]), refused(&["cluster_size"]));

    let image = scenario("zone");
    mkntfs(&image, CLUSTER, false);
    ntfscp(&image, "setup.exe", None, b"MZ");
    let zone = b"[ZoneTransfer]\r\nZoneId=3\r\n";
    ntfscp(&image, "setup.exe", Some("Zone.Identifier"), zone);
    assert_eq!(plan(&image, &[]), refused(&["zone_identifier"]));
    assert_eq!(plan(&image, &["--drop-zone-identifier"]), eligible);

    // A hundred clusters that a file leaves free do not hold a filesystem and the reserve
    // that it must leave.
    let image = scenario("full");
    let model = open(&fresh(&image));
    let bitmap = model.bitmap.as_ref().unwrap();
    let free = (bitmap.clusters() - bitmap.allocated()) as usize;
    ntfscp(
        &image,
        "fill.bin",
        None,
        &pattern(1, (free - 100) * CLUSTER),
    );
    assert_eq!(plan(&image, &[]), refused(&["insufficient_space"]));

    // Clusters that $Bitmap has allocated to nothing are no damage, and yet a volume that
    // is not what its metadata says.
    let image = scenario("leaked");
    let mut volume = fresh(&image);
    let model = open(&volume);
    let free = model.bitmap.as_ref().unwrap().free_extents().last();
    let leaked = free.unwrap().start;
    mark(&mut volume, &model, leaked..leaked + 3, true);
    fs::write(&image, &volume.0).unwrap();
    assert_eq!(plan(&image, &[]), refused(&["leaked_clusters"]));

    // The root directory is held to what every other is, and the name that the conversion
    // needs in it is taken here too.
    let image = scenario("root");
    mkntfs(&image, CLUSTER, false);
    ntfscp(&image, ".fswitch", None, b"");
    let mut volume = MemReader(fs::read(&image).unwrap());
    let model = open(&volume);
    rewrite(&mut volume, &model, ".", |attributes| {
        let ty = |attribute: &Vec<u8>| u32::from_le_bytes(attribute[..4].try_into().unwrap());
        let behind = attributes.iter().position(|attribute| ty(attribute) > 0x80);
        let stream = resident(0x80, "tag", b"of the root's own");
        attributes.insert(behind.unwrap(), stream);
    });
    fs::write(&image, &volume.0).unwrap();
    let both = refused(&["reserved_name", "alternate_stream"]);
    assert_eq!(plan(&image, &[]), both);
    assert_eq!(plan(&image, &["--drop-ads"]), refused(&["reserved_name"]));

    let image = scenario("bad");
    let mut volume = fresh(&image);
    let model = open(&volume);
    let free = model.bitmap.as_ref().unwrap().free_extents().last();
    let bad = free.unwrap().start;
    mark_bad(&mut volume, &model, bad);
    mark(&mut volume, &model, bad..bad + 1, true);
    fs::write(&image, &volume.0).unwrap();
    assert_eq!(plan(&image, &[]), refused(&["bad_clusters"]));
    assert_eq!(plan(&image, &["--map-bad-blocks"]), eligible);

    // A journal whose restart pages are torn is in the way, and no damage for all that.
    let image = scenario("torn");
    let mut volume = fresh(&image);
    let logfile = stream_offset(&open(&volume), 2, AttrType::DATA, "");
    volume.0[logfile] = 0;
    fs::write(&image, &volume.0).unwrap();
    assert_eq!(plan(&image, &[]), refused(&["unknown_journal"]));

    // EFS marks a directory in its attributes alone, and the files are looked at even when
    // the journal is torn.
    let image = scenario("efs");
    let mut fixture = populated(&image);
    let model = open(&fixture.volume);
    rewrite(&mut fixture.volume, &model, "docs", |attributes| {
        let value = usize::from(attributes[0][20]);
        attributes[0][value + 33] |= 0x40;
    });
    fs::write(&image, &fixture.volume.0).unwrap();
    assert_eq!(plan(&image, &["--drop-ads"]), refused(&["encrypted"]));
    fixture.volume.0[stream_offset(&model, 2, AttrType::DATA, "")] = 0;
    fs::write(&image, &fixture.volume.0).unwrap();
    let both = refused(&["unknown_journal", "encrypted"]);
    assert_eq!(plan(&image, &["--drop-ads"]), both);

    // Two files in the same clusters are damage, which is another matter than a refusal.
    let image = scenario("crossed");
    let mut fixture = populated(&image);
    let model = open(&fixture.volume);
    let big = named(&model, "big.bin").record;
    let stolen = first_run(&model, big, AttrType::DATA, "").start;
    let size = 4 * CLUSTER as u64;
    let attributes = [
        standard_information(),
        file_name(file_ref(ROOT, 5), "thief.bin"),
        non_resident(0x80, &[(Some(stolen), 4)], size, size),
    ];
    let thief = file_record(19, 0, &attributes);
    install(&mut fixture.volume, &model, &thief);
    fs::write(&image, &fixture.volume.0).unwrap();
    assert_eq!(
        plan(&image, &["--drop-ads"]),
        (CORRUPTION, vec!["corrupt".into()])
    );
    // So is a volume whose $MFT is lost in both copies, which there is nothing to plan for.
    let mirror = model.boot.mft_mirr_lcn as usize * CLUSTER;
    for record in [record_offset(&model, 0), mirror] {
        fixture.volume.0[record + 510] ^= 0xFF;
    }
    fs::write(&image, &fixture.volume.0).unwrap();
    let (code, stdout, stderr) = fswitch(&["migrate", "plan", image.to_str().unwrap()]);
    assert_eq!((code, stdout.as_str()), (CORRUPTION, ""));
    assert!(stderr.contains("cannot bootstrap $MFT"), "{stderr}");
}

#[test]
fn converts_a_volume_there_and_back_and_to_the_end() {
    let (path, undo) = (scratch("cli-migrate.img"), scratch("cli-migrate.undo"));
    let _ = fs::remove_file(&undo);
    let fixture = populated(&path);
    let (image, undo_file) = (path.to_str().unwrap(), undo.to_str().unwrap());
    let kind = || {
        let mut probe = Command::new("blkid");
        let probe = probe.args(["-p", "-o", "value", "-s", "TYPE", image]);
        String::from_utf8(probe.output().unwrap().stdout).unwrap()
    };
    let step = |step: &str, flags: &[&str]| {
        let args = ["migrate", step, image, "--undo-file", undo_file];
        fswitch(&[&args, flags].concat())
    };

    // What a plan refuses is refused the same way, and so is doing without the undo file
    // for no better reason than not having asked for one. Neither writes a byte.
    let (code, stdout, _) = step("run", &["--json"]);
    let report = json(&stdout);
    assert_eq!((code, &report["eligible"]), (REFUSED, &json("false")));
    assert_eq!(report["refusals"][0]["blocker"], "alternate_stream");
    let (code, _, stderr) = fswitch(&["migrate", "run", image, "--drop-ads", "--no-external-undo"]);
    assert_eq!(code, REFUSED);
    assert!(stderr.contains("--i-understand"), "{stderr}");
    assert!(fs::read(&path).unwrap() == fixture.volume.0);
    assert!(!undo.exists());

    let (code, stdout, stderr) = step("run", &["--drop-ads", "--verify-full", "--json"]);
    assert_eq!(code, OK, "{stderr}");
    let report = json(&stdout);
    assert_eq!(report["undo_file"], undo_file);
    assert_eq!(report["partition"], json("null"));
    assert_eq!(report["budget"]["bytes_relocated"], 3 * 4096);
    assert!(report["timings"]["commit_ms"].is_u64(), "{stdout}");
    assert_eq!(report["next_steps"].as_array().unwrap().len(), 4);
    assert_eq!(kind(), "ext4\n");

    // Nothing was interrupted, so there is nothing to settle, either way.
    let (code, stdout, _) = step("recover", &["--json"]);
    let report = json(&stdout);
    assert_eq!(
        (code, &report["outcome"]),
        (OK, &json("\"rolled_forward\""))
    );
    assert_eq!(report["undo"]["file"], undo_file);
    let (code, stdout, stderr) = step("rollback", &[]);
    assert_eq!(code, OK, "{stderr}");
    let lines = format!(
        "the undo record was found in {undo_file}\nrolled back: the volume is NTFS again, as \
         it was before the commit\n"
    );
    assert_eq!(stdout, lines);
    assert_eq!(kind(), "ntfs\n");
    let (code, stdout, _) = fswitch(&["audit", image]);
    assert_eq!(code, OK, "{stdout}");
    // The undo file went with the rollback. Naming it all the same is worth a warning, and
    // no more: a volume that no commit ever began on needs none. Every step names the
    // file, so that none looks where this machine keeps the undo files of its own volumes.
    let (code, stdout, _) = step("recover", &["--direction", "rollback"]);
    assert_eq!(code, WARNINGS);
    assert!(stdout.starts_with("warning    "), "{stdout}");
    assert!(
        stdout.ends_with("\nuntouched: no commit had begun, and the volume is NTFS as it was\n"),
        "{stdout}"
    );
    let (code, _, stderr) = step("rollback", &[]);
    assert_eq!(code, REFUSED);
    assert!(stderr.contains("no undo record was found"), "{stderr}");

    // Once more, and this time to the end, from where there is no way back.
    let (code, stdout, stderr) = step("run", &["--drop-ads"]);
    assert_eq!(code, OK, "{stderr}");
    assert!(
        stdout.ends_with("\nconverted to ext4, on probation\n"),
        "{stdout}"
    );
    assert!(stdout.contains("\nUndo file          "), "{stdout}");
    // Finalizing stops once the journal is there, for want of an `e2fsck` to check the
    // result with: where `fswitch` looks for its tools, there is none. That is no refusal, as
    // the volume was written to, and the file on the host is still there to say what was
    // under way.
    let tools = scratch("cli-migrate.tools");
    let _ = fs::remove_dir_all(&tools);
    fs::create_dir(&tools).unwrap();
    let path = env::var_os("PATH").unwrap();
    for tool in ["debugfs", "tune2fs"] {
        let mut found = env::split_paths(&path).map(|dir| dir.join(tool));
        let found = found.find(|tool| tool.exists()).unwrap();
        symlink(found, tools.join(tool)).unwrap();
    }
    let mut stopped = Command::new(env!("CARGO_BIN_EXE_fswitch"));
    let stopped = stopped.args(["migrate", "finalize", image, "--undo-file", undo_file]);
    let stopped = stopped.env("PATH", &tools).output().unwrap();
    let stderr = String::from_utf8(stopped.stderr).unwrap();
    assert_eq!(stopped.status.code(), Some(CORRUPTION), "{stderr}");
    assert!(
        stderr.contains("stopped while checking the filesystem"),
        "{stderr}"
    );
    assert!(
        stderr.contains("`fswitch migrate finalize`") && undo.exists(),
        "{stderr}"
    );
    let features = || {
        let mut summary = Command::new("dumpe2fs");
        let summary = summary.args(["-h", image]).output().unwrap().stdout;
        let summary = String::from_utf8(summary).unwrap();
        let features = summary
            .lines()
            .find(|line| line.starts_with("Filesystem features:"));
        features.unwrap().to_string()
    };
    assert!(features().contains("has_journal") && !features().contains("dir_index"));
    // Doing it once more takes it up from there: the directories get the hash trees that
    // are asked for this time, the result is checked, and the file goes.
    let (code, stdout, stderr) = step("finalize", &["--htree", "--json"]);
    assert_eq!(code, OK, "{stderr}");
    assert!(features().contains("dir_index") && !undo.exists());
    let report = json(&stdout);
    // What the attempt that stopped did is done, and none of it is counted as done now.
    assert_eq!(report["resumed"], true, "{stdout}");
    let done = [&report["files_unsealed"], &report["tails_zeroed"]];
    assert_eq!(done, [&json("0"), &json("0")], "{stdout}");
    let fstab = report["fstab"].as_str().unwrap();
    let line = format!(
        "UUID={} /mnt/fswitch_test ext4 defaults,noatime 0 2",
        report["uuid"].as_str().unwrap()
    );
    assert_eq!(fstab, line);
    let check = Command::new("e2fsck")
        .args(["-fn", image])
        .output()
        .unwrap();
    assert_eq!(check.status.code(), Some(0));
    for (path, contents) in fixture.files.iter().filter(|(path, _)| !path.contains(':')) {
        let read = Command::new("debugfs")
            .args(["-R", &format!("cat {path}"), image])
            .output();
        assert!(read.unwrap().stdout == *contents, "{path}");
    }
    let (code, _, stderr) = step("rollback", &[]);
    assert_eq!(code, REFUSED);
    assert!(stderr.contains("no undo record"), "{stderr}");
    let (code, _, stderr) = step("finalize", &[]);
    assert_eq!(code, REFUSED);
    assert!(stderr.contains("finalized already"), "{stderr}");
}

#[test]
fn finalizing_without_an_undo_file_is_taken_up_again_by_the_record_on_the_volume() {
    let tools = scratch("cli-resume.tools");
    let _ = fs::remove_dir_all(&tools);
    fs::create_dir(&tools).unwrap();
    let path = env::var_os("PATH").unwrap();
    let real = |tool: &str| {
        let mut found = env::split_paths(&path).map(|dir| dir.join(tool));
        found.find(|tool| tool.exists()).unwrap()
    };
    let stat = |image: &str, request: &str| {
        let mut stat = Command::new("debugfs");
        let stat = stat.args(["-R", request, image]).output().unwrap();
        String::from_utf8(stat.stdout).unwrap()
    };
    let features = |image: &str| {
        let mut summary = Command::new("dumpe2fs");
        let summary = summary.args(["-h", image]).output().unwrap().stdout;
        let summary = String::from_utf8(summary).unwrap();
        let features = summary
            .lines()
            .find(|line| line.starts_with("Filesystem features:"));
        features.unwrap().to_string()
    };

    // Finalizing stops twice at most: for want of a `tune2fs` to add the journal with, and,
    // on the second volume, once more behind a `tune2fs` that takes `debugfs` away as it
    // goes, before `/.fswitch` is removed. No file on the host says what was under way.
    for (name, twice) in [("cli-resume.img", false), ("cli-resume-journal.img", true)] {
        let path = scratch(name);
        let fixture = populated(&path);
        let image = path.to_str().unwrap();
        let flags = ["--drop-ads", "--no-external-undo", "--i-understand"];
        let (code, _, stderr) = fswitch(&[&["migrate", "run", image], &flags[..]].concat());
        assert_eq!(code, OK, "{stderr}");
        let stopped = |step: &str| {
            let mut stopped = Command::new(env!("CARGO_BIN_EXE_fswitch"));
            let stopped = stopped.args(["migrate", "finalize", image]);
            let stopped = stopped.env("PATH", &tools).output().unwrap();
            let stderr = String::from_utf8(stopped.stderr).unwrap();
            assert_eq!(stopped.status.code(), Some(CORRUPTION), "{stderr}");
            assert!(stderr.contains(step), "{stderr}");
            assert!(stderr.contains("`fswitch migrate finalize`"), "{stderr}");
        };

        let _ = fs::remove_file(tools.join("tune2fs"));
        let _ = fs::remove_file(tools.join("debugfs"));
        symlink(real("debugfs"), tools.join("debugfs")).unwrap();
        stopped("stopped while adding the journal");
        // The files are unsealed and the anchor is gone. The record is where it was, and
        // is what the next attempt goes by.
        assert!(!features(image).contains("has_journal"));
        assert!(stat(image, "stat /big.bin").contains("Flags: 0x80000\n"));
        assert_eq!(stat(image, "ls -p /.fswitch").matches("/undo/").count(), 1);
        assert!(!stat(image, "ls -p /.fswitch").contains("/ntfs-anchor/"));
        if twice {
            let script = format!(
                "#!/bin/sh\n{} \"$@\" || exit\n{} {}\n",
                real("tune2fs").display(),
                real("rm").display(),
                tools.join("debugfs").display()
            );
            fs::write(tools.join("tune2fs"), script).unwrap();
            let run = fs::Permissions::from_mode(0o755);
            fs::set_permissions(tools.join("tune2fs"), run).unwrap();
            stopped("stopped while removing the undo record");
            assert!(features(image).contains("has_journal"));
            assert_eq!(stat(image, "ls -p /.fswitch").matches("/undo/").count(), 1);
            // A filesystem with a journal is none to take back, whatever it still holds.
            for step in ["rollback", "recover"] {
                let (code, _, stderr) = fswitch(&["migrate", step, image]);
                assert_eq!(code, REFUSED, "{stderr}");
            }
        }

        let (code, stdout, stderr) = fswitch(&["migrate", "finalize", image]);
        assert_eq!(code, OK, "{stdout}{stderr}");
        assert!(
            stdout.ends_with(
                "\nfinalized: the volume is ext4 with a journal, and there is no way back\n"
            ),
            "{stdout}"
        );
        // Nothing was left to unseal or to zero, which is not to say that nothing was.
        let done = "\nUnsealed           already done in an earlier attempt\nZeroed             \
                    already done in an earlier attempt\n";
        assert!(stdout.contains(done), "{stdout}");
        assert!(features(image).contains("has_journal"));
        assert!(!stat(image, "ls -p /").contains("/.fswitch/"));
        let check = Command::new("e2fsck")
            .args(["-fn", image])
            .output()
            .unwrap();
        let report = String::from_utf8_lossy(&check.stdout);
        assert_eq!(check.status.code(), Some(0), "{report}");
        for (path, contents) in fixture.files.iter().filter(|(path, _)| !path.contains(':')) {
            let read = Command::new("debugfs")
                .args(["-R", &format!("cat {path}"), image])
                .output();
            assert!(read.unwrap().stdout == *contents, "{path}");
        }
        let (code, _, stderr) = fswitch(&["migrate", "finalize", image]);
        assert_eq!(code, REFUSED);
        assert!(stderr.contains("finalized already"), "{stderr}");
    }
}

#[test]
fn finalizing_with_a_warning_exits_with_1() {
    let (path, undo) = (scratch("cli-warned.img"), scratch("cli-warned.undo"));
    let _ = fs::remove_file(&undo);
    populated(&path);
    let image = path.to_str().unwrap();
    let flags = ["--drop-ads", "--no-external-undo", "--i-understand"];
    let (code, _, stderr) = fswitch(&[&["migrate", "run", image], &flags[..]].concat());
    assert_eq!(code, OK, "{stderr}");
    // A file that is named and is not there is worth a warning. The record on the volume
    // does, and the volume is finalized: with a warning, as a rollback of it would be.
    let named = ["--undo-file", undo.to_str().unwrap()];
    let (code, stdout, stderr) = fswitch(&[&["migrate", "finalize", image], &named[..]].concat());
    assert_eq!(code, WARNINGS, "{stdout}{stderr}");
    // How far along it is is shown in a terminal, and nowhere else.
    assert_eq!(stderr, "");
    assert!(stdout.starts_with("warning    "), "{stdout}");
    assert!(
        stdout.ends_with(
            "\nfinalized: the volume is ext4 with a journal, and there is no way back\n"
        ),
        "{stdout}"
    );
    // An attempt that is the first says what it did, and of no other.
    assert!(
        stdout
            .contains("\nUnsealed           5 files\nZeroed             past the end of 4 files\n"),
        "{stdout}"
    );
    let (code, stdout, _) = fswitch(&["migrate", "finalize", image, "--json"]);
    assert_eq!((code, stdout.as_str()), (REFUSED, ""));
}

#[test]
fn finalizing_once_more_tells_what_is_done_now_from_what_was_done_before() {
    let (path, undo) = (scratch("cli-resumed.img"), scratch("cli-resumed.undo"));
    let _ = fs::remove_file(&undo);
    populated(&path);
    let (image, undo_file) = (path.to_str().unwrap(), undo.to_str().unwrap());
    let step = |step: &str, flags: &[&str]| {
        let args = ["migrate", step, image, "--undo-file", undo_file];
        fswitch(&[&args, flags].concat())
    };
    let (code, _, stderr) = step("run", &["--drop-ads"]);
    assert_eq!(code, OK, "{stderr}");
    // Finalizing stops before a file is unsealed, for want of a `debugfs` to unseal one
    // with: where `fswitch` looks for its tools, there is nothing. The record says that the
    // volume is being finalized by then, and the ends of the files are zeroed.
    let tools = scratch("cli-resumed.tools");
    let _ = fs::remove_dir_all(&tools);
    fs::create_dir(&tools).unwrap();
    let mut stopped = Command::new(env!("CARGO_BIN_EXE_fswitch"));
    let stopped = stopped.args(["migrate", "finalize", image, "--undo-file", undo_file]);
    let stopped = stopped.env("PATH", &tools).output().unwrap();
    let stderr = String::from_utf8(stopped.stderr).unwrap();
    assert_eq!(stopped.status.code(), Some(CORRUPTION), "{stderr}");
    assert!(
        stderr.contains("stopped while freeing what only NTFS needed"),
        "{stderr}"
    );
    // Every file is still sealed, so that the attempt that takes it up unseals them all,
    // and zeroes once more what was zeroed: it says that it did, and that it was no first.
    let (code, stdout, stderr) = step("finalize", &[]);
    assert_eq!(code, OK, "{stdout}{stderr}");
    let done = "\nUnsealed           5 files (resumed)\nZeroed             past the end of 4 \
                files (resumed)\n";
    assert!(stdout.contains(done), "{stdout}");
    assert!(
        stdout.ends_with(
            "\nfinalized: the volume is ext4 with a journal, and there is no way back\n"
        ),
        "{stdout}"
    );
    let check = Command::new("e2fsck")
        .args(["-fn", image])
        .output()
        .unwrap();
    assert_eq!(check.status.code(), Some(0));
    assert!(!undo.exists());
}
