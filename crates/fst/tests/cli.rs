//! The `fst` binary from the outside: what it prints and what it exits with.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use ntfs_core::AttrType;
use serde_json::Value;
use testkit::{
    CLUSTER, LABEL, ROOT, cloud, directory_record, file_name, file_record, file_ref, first_run,
    install, named, non_resident, open, pattern, populated, record_offset, small_file,
    standard_information, stream_offset, write,
};

const OK: i32 = 0;
const WARNINGS: i32 = 1;
const CORRUPTION: i32 = 2;
const REFUSED: i32 = 3;

fn scratch(name: &str) -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join(name)
}

/// Runs `fst` and returns its exit code, standard output and standard error.
fn fst(args: &[&str]) -> (i32, String, String) {
    let run = Command::new(env!("CARGO_BIN_EXE_fst")).args(args).output();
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

    let (code, stdout, _) = fst(&["info", image, "--json"]);
    let info = json(&stdout);
    assert_eq!(code, OK);
    assert_eq!(info["label"], LABEL);
    assert_eq!(info["cluster_size"], CLUSTER);
    assert_eq!(info["dirty"], false);
    assert_eq!(info["logfile"], "empty");
    let (code, stdout, _) = fst(&["info", image]);
    assert_eq!(code, OK);
    assert!(stdout.contains("Cluster size      4096 bytes"), "{stdout}");

    // A stream that only stands in a conversion's way is nothing wrong with the volume.
    let (code, stdout, _) = fst(&["audit", image]);
    assert_eq!(code, OK, "{stdout}");
    assert!(stdout.contains("0 corruptions, 0 warnings, 1 conversion blocker"));
    let (code, stdout, _) = fst(&["audit", "--json", image]);
    assert_eq!(code, OK);
    assert_eq!(json(&stdout)["findings"][0]["kind"], "unsupported");

    // One JSON document per line.
    let (code, stdout, _) = fst(&["find", image, "--ext", "txt", "--json"]);
    assert_eq!(code, OK);
    let paths: Vec<_> = stdout
        .lines()
        .map(|line| json(line)["path"].clone())
        .collect();
    assert_eq!(
        paths,
        ["/small.txt", "/docs/note.txt", "/docs/sub/deep.txt"]
    );
    let (_, stdout, _) = fst(&["find", image, "--type", "dir", "--name", "S*"]);
    assert_eq!(stdout, "/docs/sub\n");
    let (_, stdout, _) = fst(&["find", image, "--name", "S*", "--case-sensitive"]);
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
    let (_, stdout, _) = fst(&sized);
    assert_eq!(stdout, "/big.bin\n/docs/link.bin\n");
    // ntfs-3g stamped what it wrote; the records built by hand date from 1601.
    let dated = |flag: &str, time: &str| {
        let (code, stdout, stderr) = fst(&["find", image, "--name", "*.txt", flag, time]);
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
    let (code, _, stderr) = fst(&["find", image, "--modified-after", "yesterday"]);
    assert_eq!(code, REFUSED);
    assert!(stderr.contains("YYYY-MM-DD"), "{stderr}");

    let (code, stdout, _) = fst(&["du", image, "--max-depth", "0", "--json"]);
    assert_eq!(code, OK);
    let usage = json(&stdout);
    assert_eq!(usage.as_array().unwrap().len(), 1);
    assert_eq!(
        (&usage[0]["path"], &usage[0]["files"]),
        (&json("\"/\""), &json("5"))
    );
    let (_, stdout, _) = fst(&["du", image]);
    assert_eq!(stdout.lines().count(), 4, "a heading and three directories");

    let (code, stdout, _) = fst(&["inspect", image, "#16", "--json"]);
    assert_eq!(code, OK);
    assert_eq!(json(&stdout)["paths"][0], "/docs/note.txt");
    let (code, stdout, _) = fst(&["inspect", image, "/docs/note.txt"]);
    assert_eq!(code, OK);
    assert!(
        stdout.starts_with("Record 16, sequence 1: file with 1 hard link\n  offset      byte "),
        "{stdout}"
    );
    let (code, _, stderr) = fst(&["inspect", image, "/docs/nothing"]);
    assert_eq!(code, REFUSED);
    assert!(stderr.contains("/docs/nothing"), "{stderr}");

    let out = scratch("cli-sound-out");
    let _ = fs::remove_dir_all(&out);
    let salvage = ["salvage", image, "--json", "--out", out.to_str().unwrap()];
    let (code, stdout, _) = fst(&salvage);
    assert_eq!(code, OK);
    assert_eq!(json(&stdout)["files"], 6);
    for (path, contents) in &fixture.files {
        assert!(
            fs::read(out.join(&path[1..])).unwrap() == *contents,
            "{path}"
        );
    }
    // Nothing is extracted over what is there already.
    let (code, _, stderr) = fst(&salvage);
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
    let (code, stdout, _) = fst(&["audit", image]);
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
    let (code, stdout, _) = fst(&["audit", image]);
    assert_eq!(code, CORRUPTION, "{stdout}");
    let claimed = format!(
        "clusters {stolen}..{} are claimed by both /big.bin (record {big}, $DATA) and \
         /thief.bin (record 19, $DATA)",
        stolen + 4
    );
    assert!(stdout.contains(&claimed), "{stdout}");
    let (code, stdout, _) = fst(&["audit", image, "--json"]);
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
    let (code, stdout, stderr) = fst(&["audit", image]);
    assert_eq!((code, stdout.as_str()), (CORRUPTION, ""));
    assert!(stderr.contains("cannot bootstrap $MFT"), "{stderr}");
    let (code, ..) = fst(&["info", image]);
    assert_eq!(code, REFUSED);

    // Nor is one that its device holds only half of.
    fs::write(image, &fixture.volume.0[..fixture.volume.0.len() / 2]).unwrap();
    let (code, stdout, stderr) = fst(&["audit", image]);
    assert_eq!((code, stdout.as_str()), (CORRUPTION, ""));
    assert!(stderr.contains("its device holds only"), "{stderr}");
}

#[test]
fn a_cloud_file_that_is_partly_elsewhere_is_salvaged_in_part() {
    let image = scratch("cli-cloud.img");
    let mut volume = testkit::fresh(&image);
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
    let (code, stdout, stderr) = fst(&[&args[..], &[out.to_str().unwrap()]].concat());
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
    let mut volume = testkit::fresh(&image);
    let model = open(&volume);
    let (long, directory) = ("\u{20AC}".repeat(255), file_ref(16, 1));
    let record = directory_record(directory, file_ref(ROOT, 5), &long, &[]);
    install(&mut volume, &model, &record);
    for number in 17..24 {
        let record = small_file(number, directory, &long, b"");
        install(&mut volume, &model, &record);
    }
    fs::write(&image, &volume.0).unwrap();

    let mut find = Command::new(env!("CARGO_BIN_EXE_fst"));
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
        let (code, stdout, stderr) = fst(args);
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
    let (code, stdout, _) = fst(&["salvage", "--help"]);
    assert_eq!(code, OK);
    assert!(stdout.contains("--skip-bad-sectors"), "{stdout}");
}
