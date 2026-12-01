//! The operations on real volumes: one that ntfs-3g and hand-built records populate, then the
//! same volume damaged in the ways that the operations exist to cope with.

#[allow(dead_code)]
mod common;

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::{fs, iter, str};

use fswitch::ext4_plan::{Blocker, Body, Ext4Plan, PlanOptions, ROOT_INO, Refusal, Source, plan};
use fswitch::ntfs_core::{
    AttrType, BlockReader, Content, Diagnostic, Hibernation, InterixKind, MemReader, ReparseKind,
    Run, VolumeModel,
};
use fswitch::ntfs_ops::{
    BadRange, Claimant, DuEntry, Feature, FindFilter, InspectTarget, Issue, Kind, PathIndex,
    SalvageOptions, SalvageReport, Severity, SkipReason, Summary, audit, du, find, info, inspect,
    salvage,
};

use crate::common::{
    BadSectors, CLUSTER, LABEL, Populated, ROOT, attribute_offset, cloud, compressed,
    directory_record, ea, file_name, file_record, file_ref, first_run, index_root, install,
    interix_link, mark_bad, mark_system, mkntfs, named, non_resident, ntfscp, open, pattern, put,
    record_offset, resident, rewrite, small_file, standard_information, stream_offset, symlink,
    tagged, tool, utf16, write,
};

type Files = BTreeMap<String, Vec<u8>>;

const BITMAP: u64 = 6;

fn scratch(name: &str) -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join(name)
}

fn populated_image() -> PathBuf {
    scratch("ops-populated.img")
}

/// A copy of the populated volume, for tests that go on to damage it, and the files that a
/// salvage of it must produce.
fn populated() -> (MemReader, Files) {
    static FIXTURE: OnceLock<Populated> = OnceLock::new();
    let fixture = FIXTURE.get_or_init(|| common::populated(&populated_image()));
    let files = fixture.files.iter();
    let files = files.map(|(path, contents)| (path[1..].to_string(), contents.clone()));
    (MemReader(fixture.volume.0.clone()), files.collect())
}

/// Every file below `dir` by its path from there, with its contents. Nothing there may be
/// anything but a directory or a regular file.
fn tree(dir: &Path) -> Files {
    let mut files = Files::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            let kind = fs::symlink_metadata(&path).unwrap().file_type();
            if kind.is_dir() {
                pending.push(path);
            } else {
                assert!(kind.is_file(), "{path:?} is neither file nor directory");
                let name = path.strip_prefix(dir).unwrap().to_str().unwrap();
                files.insert(name.into(), fs::read(&path).unwrap());
            }
        }
    }
    files
}

/// Compares two trees file by file, which keeps megabytes of contents out of a failure.
#[track_caller]
fn assert_same(extracted: &Files, expected: &Files) {
    let names = |files: &Files| files.keys().cloned().collect::<Vec<_>>();
    assert_eq!(names(extracted), names(expected));
    for (name, contents) in expected {
        let at = extracted[name]
            .iter()
            .zip(contents)
            .position(|(a, b)| a != b);
        assert!(
            extracted[name] == *contents,
            "{name} differs at {at:?}: {} vs {} bytes",
            extracted[name].len(),
            contents.len()
        );
    }
}

/// Salvages `volume` into a new directory called `name`.
fn extract(volume: &dyn BlockReader, name: &str, skip_bad_sectors: bool) -> (SalvageReport, Files) {
    let out_dir = scratch(name);
    let _ = fs::remove_dir_all(&out_dir);
    let model = open(volume);
    let options = SalvageOptions {
        out_dir,
        skip_bad_sectors,
        include_system: false,
    };
    let index = PathIndex::build(&model);
    let report = salvage(volume, &model, &index, &options).unwrap();
    (report, tree(&options.out_dir))
}

fn claimant(model: &VolumeModel, name: &str, path: &str) -> Claimant {
    Claimant {
        record: named(model, name).record,
        path: path.into(),
        stream: "$DATA".into(),
    }
}

#[test]
fn sound_volume_checks_out_and_answers_match_ground_truth() {
    let (volume, files) = populated();
    let model = open(&volume);
    let index = PathIndex::build(&model);
    let image = populated_image();
    let image = image.to_str().unwrap();
    // ntfs-3g resolves the hand-built part of the tree too.
    assert_eq!(
        tool("ntfscat", &[image, "docs/sub/deep.txt"]),
        files["docs/sub/deep.txt"]
    );

    // Nothing is wrong with the volume. Only the stream `tag` stands in a conversion's way.
    let report = audit(&volume, &model, &index);
    let blockers = 1;
    assert_eq!(
        report.summary,
        Summary {
            blockers,
            ..Summary::default()
        },
        "{:#?}",
        report.findings
    );
    let [finding] = &report.findings[..] else {
        panic!("{:#?}", report.findings)
    };
    assert_eq!(finding.severity, Severity::Blocker);
    assert!(
        matches!(
            &finding.issue,
            Issue::Unsupported { feature: Feature::AlternateStream, files: 1, bytes: 300_000, examples }
                if examples[..] == ["/big.bin"]
        ),
        "{finding:?}"
    );

    let volume_info = info(&model);
    let ntfsinfo = tool("ntfsinfo", &["-m", image]);
    let ntfsinfo = str::from_utf8(&ntfsinfo).unwrap();
    let free = ntfsinfo
        .lines()
        .find_map(|line| line.trim().strip_prefix("Free Clusters:"));
    let free = free.unwrap().split_whitespace().next().unwrap();
    assert_eq!(volume_info.free_clusters, Some(free.parse().unwrap()));
    assert_eq!(volume_info.label.as_deref(), Some(LABEL));
    assert_eq!(volume_info.cluster_size, CLUSTER as u32);
    assert_eq!(volume_info.total_clusters, 4095);
    assert_eq!(volume_info.ntfs_version.as_deref(), Some("3.1"));
    assert_eq!(volume_info.dirty, Some(false));
    assert_eq!(volume_info.logfile, Some("empty"));
    assert_eq!(volume_info.hibernation, "inactive");
    assert_eq!((volume_info.mft_fragments, volume_info.diagnostics), (1, 0));
    assert_eq!(
        volume_info.mft_records,
        named(&model, "docs").record + 1,
        "docs was the last file to get a record"
    );

    let paths = |filter: FindFilter| {
        let found = find(&model, &index, &filter);
        found
            .into_iter()
            .map(|entry| entry.path)
            .collect::<Vec<_>>()
    };
    let by_name = |name: &str, case_sensitive| FindFilter {
        name: Some(name.into()),
        case_sensitive,
        ..FindFilter::default()
    };
    assert_eq!(
        paths(by_name("*.BIN", false)),
        ["/big.bin", "/docs/link.bin"]
    );
    assert_eq!(paths(by_name("*.BIN", true)), [""; 0]);
    assert_eq!(
        paths(by_name("????.txt", true)),
        ["/docs/note.txt", "/docs/sub/deep.txt"]
    );
    let by_extension = FindFilter {
        ext: Some(".TXT".into()),
        max_size: Some(100),
        ..FindFilter::default()
    };
    assert_eq!(
        paths(by_extension),
        ["/docs/note.txt", "/docs/sub/deep.txt"],
        "small.txt is larger"
    );
    let larger = FindFilter {
        ext: Some("txt".into()),
        min_size: Some(120),
        kind: Some(Kind::File),
        ..FindFilter::default()
    };
    assert_eq!(paths(larger), ["/small.txt"]);
    let directories = FindFilter {
        kind: Some(Kind::Directory),
        name: Some("s*".into()),
        ..FindFilter::default()
    };
    assert_eq!(paths(directories), ["/docs/sub"]);

    // The hard link counts once, under its first path; NTFS's own files do not count.
    let usage = |max_depth| {
        let entries = du(&model, &index, max_depth).into_iter();
        let entries = entries.map(
            |DuEntry {
                 path,
                 logical,
                 allocated,
                 files,
             }| { (path, logical, allocated, files) },
        );
        entries.collect::<Vec<_>>()
    };
    let data: usize = ["big.bin", "big.bin:tag", "small.txt"]
        .iter()
        .map(|name| files[*name].len())
        .sum();
    let root = ("/".to_string(), data as u64 + 15, 74 * CLUSTER as u64, 5);
    let docs = ("/docs".to_string(), 15, 0, 2);
    assert_eq!(
        usage(None),
        [root.clone(), docs.clone(), ("/docs/sub".into(), 9, 0, 1)]
    );
    assert_eq!(usage(Some(1)), [root, docs]);

    // A path leads to its record whatever its case, and the record to every path.
    let target: InspectTarget = "/DOCS/link.bin".parse().unwrap();
    let linked = inspect(&model, &index, &target).unwrap();
    assert_eq!(linked.record, named(&model, "big.bin").record);
    assert_eq!(linked.hard_links, 2);
    assert_eq!(linked.paths, ["/big.bin", "/docs/link.bin"]);
    let data = linked
        .streams
        .iter()
        .find(|stream| stream.attribute == "$DATA");
    let data = data.unwrap();
    assert_eq!((data.size, data.resident), (300_000, false));
    // The byte offset of the first run is where the file starts on the volume.
    let offset = data.runs[0].offset.unwrap() as usize;
    assert_eq!(volume.0[offset..offset + 64], files["big.bin"][..64]);
    let tag = linked
        .streams
        .iter()
        .find(|stream| stream.attribute == "$DATA:tag");
    assert!(tag.unwrap().resident);
    assert!(linked.modified.unwrap().starts_with("20"));

    let by_number = inspect(&model, &index, &"#16".parse().unwrap()).unwrap();
    assert_eq!(by_number.paths, ["/docs/note.txt"]);
    assert_eq!(by_number.offset, Some(record_offset(&model, 16) as u64));
    assert!(inspect(&model, &index, &"/docs/missing".parse().unwrap()).is_none());
    assert!(inspect(&model, &index, &"#19".parse().unwrap()).is_none());
}

#[test]
fn salvage_reproduces_every_file() {
    let (volume, files) = populated();
    let (report, extracted) = extract(&volume, "ops-sound", false);
    assert_same(&extracted, &files);
    assert_eq!(
        (report.directories, report.files, report.hard_links),
        (2, 6, 2)
    );
    let bytes: usize = files.values().map(Vec::len).sum();
    let linked = files["docs/link.bin"].len() + files["docs/link.bin:tag"].len();
    assert_eq!(report.bytes, (bytes - linked) as u64);
    assert!(
        report.skipped.is_empty() && report.bad_ranges.is_empty(),
        "{report:?}"
    );
    // The second name is a link to the first, not a copy of it, and so is its named stream.
    let inode = |name: &str| {
        let path = scratch("ops-sound").join(name);
        fs::metadata(path).unwrap().ino()
    };
    assert_eq!(inode("big.bin"), inode("docs/link.bin"));
    assert_eq!(inode("big.bin:tag"), inode("docs/link.bin:tag"));

    // On request, NTFS's own files come along: $Boot is what the volume starts with, and
    // $MFTMirr what $MFT does.
    let out_dir = scratch("ops-system");
    let _ = fs::remove_dir_all(&out_dir);
    let model = open(&volume);
    let options = SalvageOptions {
        out_dir,
        skip_bad_sectors: false,
        include_system: true,
    };
    salvage(&volume, &model, &PathIndex::build(&model), &options).unwrap();
    let system = tree(&options.out_dir);
    assert_eq!(system["$Boot"], volume.0[..8192]);
    let mft = record_offset(&model, 0);
    assert_eq!(system["$MFTMirr"], volume.0[mft..mft + CLUSTER]);
    assert_eq!(system["big.bin"], files["big.bin"]);
}

#[test]
fn salvage_leaves_holes_and_unwritten_tails_as_zeroes() {
    let (mut volume, _) = populated();
    let model = open(&volume);
    // Free clusters full of stale bytes. The file lies in the first and, behind a hole of two
    // clusters, in the next two, of which only ten bytes were ever written.
    let free = model.bitmap.as_ref().unwrap().free_extents().last();
    let free = free.unwrap().start;
    let stale = pattern(4, 18 * CLUSTER);
    write(&mut volume, free as usize * CLUSTER, &stale);
    let (size, valid) = (5 * CLUSTER - 100, 3 * CLUSTER + 10);
    let runs = [(Some(free), 1), (None, 2), (Some(free + 3), 2)];
    let attributes = [
        standard_information(),
        file_name(file_ref(ROOT, 5), "holes.bin"),
        non_resident(0x80, &runs, size as u64, valid as u64),
    ];
    install(&mut volume, &model, &file_record(19, 0, &attributes));
    // A file of as many bytes, all of them written, whose runs end after its first cluster.
    let attributes = [
        standard_information(),
        file_name(file_ref(ROOT, 5), "cut.bin"),
        non_resident(0x80, &[(Some(free), 1)], size as u64, size as u64),
    ];
    install(&mut volume, &model, &file_record(20, 0, &attributes));
    // A compressed file of two units, whose runs end two clusters into the second. Sixteen
    // clusters are a unit stored as it is; two with nothing behind them may as well be LZNT1.
    let unit = 16 * CLUSTER;
    let runs = [(Some(free), 16), (Some(free + 16), 2)];
    let attributes = [
        standard_information(),
        file_name(file_ref(ROOT, 5), "packed.bin"),
        compressed(non_resident(0x80, &runs, 2 * unit as u64, 2 * unit as u64)),
    ];
    install(&mut volume, &model, &file_record(21, 0, &attributes));

    let (report, extracted) = extract(&volume, "ops-holes", false);
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    let mut expected = vec![0; size];
    expected[..CLUSTER].copy_from_slice(&stale[..CLUSTER]);
    let cut = expected.clone();
    expected[3 * CLUSTER..valid].copy_from_slice(&stale[3 * CLUSTER..valid]);
    assert!(extracted["holes.bin"] == expected);
    // Zeroes that stand for a hole are the file's own. Those that stand for clusters that
    // nothing locates are on record.
    assert!(extracted["cut.bin"] == cut);
    // So are those that stand for all of a unit that is not all there.
    let packed = [&stale[..unit], &vec![0; unit]].concat();
    assert!(extracted["packed.bin"] == packed);
    let unmapped = |path: &str, offset: usize, len: usize| BadRange {
        path: path.into(),
        offset: offset as u64,
        len: len as u64,
    };
    let lost = [
        unmapped("cut.bin", CLUSTER, size - CLUSTER),
        unmapped("packed.bin", unit, unit),
    ];
    assert_eq!(report.bad_ranges, lost);
}

#[test]
fn salvage_decompresses_what_ntfs3g_compressed() {
    // Text that compresses, zeroes that take no clusters at all, and noise that is stored
    // as it is, on clusters too small for a conversion.
    let image = scratch("ops-compressed.img");
    mkntfs(&image, 512, true);
    let text = (0..4000).map(|line| format!("line {line} of a file that compresses well\n"));
    let mut seed = 5u64;
    let noise = iter::repeat_with(|| {
        seed = seed.wrapping_mul(0x5851_F42D_4C95_7F2D).wrapping_add(1);
        (seed >> 56) as u8
    });
    let contents = [
        text.collect::<String>().into_bytes(),
        vec![0; 40_000],
        noise.take(30_000).collect(),
    ];
    let contents = contents.concat();
    ntfscp(&image, "packed.bin", None, &contents);

    let volume = MemReader(fs::read(&image).unwrap());
    let model = open(&volume);
    let report = audit(&volume, &model, &PathIndex::build(&model));
    let [cluster_size, compressed] = &report.findings[..] else {
        panic!("{:#?}", report.findings)
    };
    assert!(
        matches!(cluster_size.issue, Issue::ClusterSize { cluster_size: 512 }),
        "{cluster_size:?}"
    );
    assert!(
        matches!(
            &compressed.issue,
            Issue::Unsupported { feature: Feature::Compressed, files: 1, bytes, .. }
                if *bytes == contents.len() as u64
        ),
        "{compressed:?}"
    );
    assert_eq!(report.summary.blockers, 2);

    let (report, extracted) = extract(&volume, "ops-compressed", false);
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    assert!(extracted["packed.bin"] == contents);

    // A bad sector costs all of a unit that was compressed, which only decodes as a whole,
    // and no more than its cluster of a unit that was stored as it is.
    let packed = named(&model, "packed.bin").stream(AttrType::DATA, "");
    let Content::NonResident(data) = &packed.unwrap().content else {
        panic!("resident")
    };
    let run = |wanted: fn(&&Run) -> bool| {
        let mut stored = data.runs.iter().filter(|run| run.lcn.is_some());
        stored.find(wanted).unwrap()
    };
    let compressed = run(|run| run.vcn % 16 == 0 && run.clusters < 16);
    // Long enough to hold a whole unit wherever it starts, of which this is the sixth cluster.
    let verbatim = run(|run| run.clusters >= 31);
    let sixth = verbatim.vcn.next_multiple_of(16) + 5;
    let cases = [
        (compressed.lcn.unwrap(), compressed.vcn..compressed.vcn + 16),
        (
            verbatim.lcn.unwrap() + sixth - verbatim.vcn,
            sixth..sixth + 1,
        ),
    ];
    for (bad, lost) in cases {
        let (bad, lost) = (bad * 512, lost.start * 512..lost.end * 512);
        let failing = BadSectors {
            volume: MemReader(volume.0.clone()),
            bad: bad..bad + 512,
        };
        let (report, extracted) = extract(&failing, "ops-compressed-bad", true);
        let mut expected = contents.clone();
        expected[lost.start as usize..lost.end as usize].fill(0);
        assert!(extracted["packed.bin"] == expected, "{lost:?}");
        let bad_range = BadRange {
            path: "packed.bin".into(),
            offset: lost.start,
            len: lost.end - lost.start,
        };
        assert_eq!(report.bad_ranges, [bad_range]);
    }
}

#[test]
fn tells_what_a_conversion_cannot_carry_over() {
    let mut volume = common::fresh(&scratch("ops-unsupported.img"));
    let model = open(&volume);
    let root = file_ref(ROOT, 5);
    let file = |number, name, data: Vec<Vec<u8>>| {
        let attributes = [vec![standard_information(), file_name(root, name)], data].concat();
        file_record(number, 0, &attributes)
    };
    let mut encrypted = resident(0x80, "", b"ciphertext");
    encrypted[13] = 0x40;
    let zone = resident(0x80, "Zone.Identifier", b"[ZoneTransfer]");
    let mut junction = file(
        19,
        "junction",
        vec![index_root(file_ref(19, 1), &[]), symlink("\\??\\D:\\")],
    );
    junction[22] |= 2;
    let records = [
        file(16, "secret.txt", vec![encrypted]),
        file(17, "download.exe", vec![resident(0x80, "", b"MZ"), zone]),
        file(18, "a/b", vec![resident(0x80, "", b"posix")]),
        junction,
    ];
    for record in records {
        install(&mut volume, &model, &record);
    }

    let model = open(&volume);
    let report = audit(&volume, &model, &PathIndex::build(&model));
    let unsupported = report
        .findings
        .iter()
        .filter_map(|finding| match &finding.issue {
            Issue::Unsupported {
                feature, examples, ..
            } => Some((finding.severity, *feature, examples.join(" "))),
            _ => None,
        });
    assert_eq!(
        unsupported.collect::<Vec<_>>(),
        [
            (Severity::Blocker, Feature::Encrypted, "/secret.txt".into()),
            (Severity::Blocker, Feature::Name, "/a/b".into()),
            // A conversion refuses the stream unless it is told to leave it out, and an
            // audit says so of the conversion that is told nothing.
            (
                Severity::Blocker,
                Feature::ZoneIdentifier,
                "/download.exe".into()
            ),
            (Severity::Info, Feature::AbsoluteLink, "/junction".into()),
        ]
    );
    assert_eq!((report.summary.blockers, report.summary.info), (3, 1));
    let zone = report.findings.iter().find(|finding| {
        matches!(
            finding.issue,
            Issue::Unsupported {
                feature: Feature::ZoneIdentifier,
                ..
            }
        )
    });
    let zone = &zone.unwrap().message;
    assert!(zone.contains("--drop-zone-identifier"), "{zone}");

    // Salvage has no such qualms, except about what it cannot read or will not follow.
    let (report, extracted) = extract(&volume, "ops-unsupported", false);
    let expected = [
        ("download.exe", &b"MZ"[..]),
        ("download.exe:Zone.Identifier", b"[ZoneTransfer]"),
        ("a_b", b"posix"),
    ];
    let expected = expected.map(|(name, contents)| (name.to_string(), contents.to_vec()));
    assert_same(&extracted, &Files::from(expected));
    let skipped = report.skipped.iter();
    let skipped: Vec<_> = skipped
        .map(|skipped| (skipped.path.as_str(), skipped.reason))
        .collect();
    assert_eq!(
        skipped,
        [
            ("/secret.txt", SkipReason::Encrypted),
            ("/junction", SkipReason::ReparsePoint)
        ]
    );
}

/// What an audit says is in a conversion's way is what a plan refuses the volume for: the
/// same files, counted the same way, under the same names.
#[test]
fn audit_and_plan_agree_on_what_is_in_the_way_of_a_conversion() {
    let image = scratch("ops-blockers.img");
    common::fresh(&image);
    // What only a mode in `$LXMOD` tells from a regular file, as WSL 1 and the kernel's
    // ntfs3 leave a socket, a FIFO and the two kinds of device node.
    let special = [
        ("socket", 0o140_755),
        ("fifo", 0o010_644),
        ("null", 0o020_666),
        ("disk", 0o060_660),
    ];
    let plain = ["dir", "dangling", "lost+found", ".fswitch", "setup.exe"];
    for name in special.iter().map(|(name, _)| name).chain(&plain) {
        ntfscp(&image, name, None, b"");
    }
    // The name of the stream is told from any other whatever its case.
    let zone = b"[ZoneTransfer]\r\nZoneId=3\r\n";
    ntfscp(&image, "setup.exe", Some("zone.identifier"), zone);
    ntfscp(
        &image,
        "kept.txt",
        None,
        b"nothing is the matter with this one",
    );

    let mut volume = MemReader(fs::read(&image).unwrap());
    let model = open(&volume);
    for (name, mode) in special {
        rewrite(&mut volume, &model, name, |attributes| {
            attributes.push(ea(&[("$LXUID", 1000), ("$LXMOD", mode)]));
        });
    }
    // A link to nowhere that a path could name: a WSL symlink whose target holds a NUL.
    rewrite(&mut volume, &model, "dangling", |attributes| {
        let target = b"a\0b";
        let value = [
            &0xA000_001Du32.to_le_bytes()[..],
            &(4 + target.len() as u16).to_le_bytes(),
            &[0, 0, 2, 0, 0, 0],
            target,
        ];
        attributes.push(resident(0xC0, "", &value.concat()));
    });
    // A directory that holds one name twice, a directory that EFS has marked, which only
    // its attributes say, and a link that is a directory with something in it.
    let dir = named(&model, "dir");
    let dir = file_ref(dir.record, dir.sequence);
    let (vault, junction) = (file_ref(18, 1), file_ref(19, 1));
    let children = [(file_ref(16, 1), "twice"), (file_ref(17, 1), "twice")];
    let children = [&children[..], &[(vault, "vault"), (junction, "junction")]].concat();
    let root = file_ref(ROOT, 5);
    let mut marked = vec![0; 48];
    marked[33] = 0x40;
    let vault = [
        resident(0x10, "", &marked),
        file_name(dir, "vault"),
        index_root(vault, &[]),
    ];
    let within = [
        standard_information(),
        file_name(dir, "junction"),
        index_root(junction, &[(file_ref(20, 1), "inside")]),
        symlink("\\??\\D:\\"),
    ];
    let mut directories = [file_record(18, 0, &vault), file_record(19, 0, &within)];
    for directory in &mut directories {
        directory[22] |= 2;
    }
    let [vault, within] = directories;
    let records = [
        directory_record(dir, root, "dir", &children),
        small_file(16, dir, "twice", b"one"),
        small_file(17, dir, "twice", b"and the other"),
        vault,
        within,
        small_file(20, junction, "inside", b"what the link holds"),
    ];
    for record in records {
        install(&mut volume, &model, &record);
    }
    fs::write(&image, &volume.0).unwrap();

    let model = open(&volume);
    let index = PathIndex::build(&model);
    let report = audit(&volume, &model, &index);
    // Nothing is wrong with the volume, so that a plan gets as far as its files.
    let summary = report.summary;
    assert_eq!(
        (summary.corruptions, summary.warnings),
        (0, 0),
        "{:#?}",
        report.findings
    );
    let found = |severity| {
        let findings = report.findings.iter();
        let found = findings.filter(move |finding| finding.severity == severity);
        found.map(|finding| match &finding.issue {
            Issue::Unsupported {
                feature,
                files,
                examples,
                ..
            } => {
                let mut examples = examples.clone();
                examples.sort();
                (*feature, *files, examples.join(" "))
            }
            issue => panic!("{issue:?}"),
        })
    };
    let blockers: Vec<_> = found(Severity::Blocker).collect();
    let expected = [
        (Feature::Encrypted, 1, "/dir/vault"),
        (Feature::DuplicateName, 1, "/dir/twice"),
        (Feature::ReservedName, 2, "/.fswitch /lost+found"),
        (Feature::Link, 2, "/dangling /dir/junction"),
        (Feature::SpecialFile, 4, "/disk /fifo /null /socket"),
        (Feature::ZoneIdentifier, 1, "/setup.exe"),
    ];
    let expected = expected.map(|(feature, files, examples)| (feature, files, examples.into()));
    assert_eq!(blockers, expected);
    assert_eq!(summary.blockers, 6);
    let info: Vec<_> = found(Severity::Info).collect();
    assert_eq!(info, [(Feature::AbsoluteLink, 1, "/dir/junction".into())]);

    // A plan that is asked for nothing in particular refuses the volume for each of them,
    // and for nothing else.
    let refused = plan(&model, &report, &index, &PlanOptions::default()).unwrap_err();
    let refused = refused.iter().map(|refusal| match refusal {
        Refusal::Files {
            blocker,
            files,
            examples,
            ..
        } => {
            // The two have one name for what they are about, for programs too.
            let names = [json(blocker), json(&Feature::from(*blocker))];
            assert_eq!(names[0], names[1]);
            let mut examples = examples.clone();
            examples.sort();
            (Feature::from(*blocker), *files, examples.join(" "))
        }
        refusal => panic!("{refusal:?}"),
    });
    assert_eq!(refused.collect::<Vec<_>>(), blockers);
}

/// What ntfs-3g shows as a symlink or as a device node is one to a conversion too, and what
/// only looks the part is the file that it is to Windows.
#[test]
fn interix_files_are_told_from_the_files_that_only_look_like_them() {
    // A path as Linux writes them, with what a shell would trip over, and one that takes
    // more bytes than a record has room for.
    let (near, far) = ("../a dir/\"café\" 🦀", "far/".repeat(120) + "away");
    let numbers = [1u64, 3].map(u64::to_le_bytes).concat();
    let device = |magic: &[u8; 8]| [&magic[..], &numbers].concat();
    let links = [("link", interix_link(near)), ("far", interix_link(&far))];
    let devices = [
        ("null", device(b"IntxCHR\0")),
        ("disk", device(b"IntxBLK\0")),
    ];
    // A socket, a FIFO and the two kinds of device node, as WSL tags them.
    let tags = ["af_unix", "lx_fifo", "lx_chr", "lx_blk"];
    // Files with the system attribute that are no more than files: nothing and one byte,
    // which is all that Interix has for a FIFO and a socket, and what any number of the
    // files are that Windows keeps for itself; targets that are no text, and a device node
    // with a byte too many; and two clusters that start like no Interix file.
    let unpaired = [&b"IntxLNK\x01"[..], &[0x61, 0, 0x3E, 0xD8]].concat();
    let system = [
        ("fifo", Vec::new()),
        ("socket", vec![1]),
        ("unpaired", unpaired),
        ("nul", interix_link("a\0b")),
        ("odd", [interix_link("target"), vec![0]].concat()),
        ("fat", [device(b"IntxCHR\0"), vec![0]].concat()),
        ("plain.bin", pattern(9, 2 * CLUSTER)),
    ];
    // And a link in all but the attribute.
    let unmarked = [("unmarked", interix_link(near))];
    let build = |image: &Path, special: bool| {
        common::fresh(image);
        let devices = devices.iter().filter(|_| special);
        let marked = links.iter().chain(devices).chain(&system);
        for (name, contents) in marked.clone().chain(&unmarked) {
            ntfscp(image, name, None, contents);
        }
        for name in tags.iter().filter(|_| special) {
            ntfscp(image, name, None, b"");
        }
        let mut volume = MemReader(fs::read(image).unwrap());
        let model = open(&volume);
        for (name, _) in marked {
            mark_system(&mut volume, &model, name);
        }
        for (tag, name) in (0x8000_0023..).zip(tags).filter(|_| special) {
            rewrite(&mut volume, &model, name, |attributes| {
                attributes.push(tagged(tag));
                // WSL says it of a FIFO in its mode too, and it is one file for that.
                attributes.extend((name == "lx_fifo").then(|| ea(&[("$LXMOD", 0o010_644)])));
            });
        }
        volume
    };

    let volume = build(&scratch("ops-interix.img"), true);
    let model = open(&volume);
    assert!(model.diagnostics.is_empty(), "{:?}", model.diagnostics);
    let interix = |name| named(&model, name).interix.clone();
    let link = |name| match interix(name) {
        Some(InterixKind::Symlink { target }) => Some(target.to_string()),
        _ => None,
    };
    assert_eq!(link("link").as_deref(), Some(near));
    assert_eq!(link("far"), Some(far.clone()));
    let resident = |name| {
        let data = named(&model, name).stream(AttrType::DATA, "").unwrap();
        matches!(data.content, Content::Resident(_))
    };
    assert!(resident("link") && !resident("far") && !resident("plain.bin"));
    let (major, minor) = (1, 3);
    assert_eq!(
        interix("null"),
        Some(InterixKind::CharDevice { major, minor })
    );
    assert_eq!(
        interix("disk"),
        Some(InterixKind::BlockDevice { major, minor })
    );
    for (name, _) in system.iter().chain(&unmarked) {
        assert_eq!(interix(name), None, "{name}");
    }
    for name in tags {
        let file = named(&model, name);
        let kind = file.reparse.as_ref().map(|reparse| &reparse.kind);
        assert_eq!(kind, Some(&ReparseKind::WslSpecial), "{name}");
        assert_eq!(file.interix, None, "{name}");
    }

    // Of a file that starts like none of them, no more is read than says so. One that
    // cannot be told for what it is, is not taken for a regular file.
    let clusters = |name| first_run(&model, named(&model, name).record, AttrType::DATA, "");
    let unreadable = |bytes: std::ops::Range<u64>| {
        let volume = MemReader(volume.0.clone());
        let volume = BadSectors { volume, bad: bytes };
        open(&volume).diagnostics
    };
    let second = (clusters("plain.bin").start + 1) * CLUSTER as u64;
    assert!(unreadable(second..second + 512).is_empty());
    let first = clusters("far").start * CLUSTER as u64;
    let far_record = named(&model, "far").record;
    for bad in [first..first + 512, first + 512..first + 1024] {
        let found = unreadable(bad);
        let [
            Diagnostic::UnreadableStream {
                record,
                ty: AttrType::DATA,
                ..
            },
        ] = found[..]
        else {
            panic!("{found:?}")
        };
        assert_eq!(record, far_record);
    }

    // An audit and a plan refuse the same six files, as what they are and as nothing else,
    // and the audit says what becomes of the links.
    let index = PathIndex::build(&model);
    let report = audit(&volume, &model, &index);
    let summary = report.summary;
    assert_eq!(
        (summary.corruptions, summary.warnings, summary.blockers),
        (0, 0, 1),
        "{:#?}",
        report.findings
    );
    let found = |severity| {
        let findings = report.findings.iter();
        let found = findings.filter(move |finding| finding.severity == severity);
        found.map(|finding| match &finding.issue {
            Issue::Unsupported {
                feature,
                files,
                examples,
                ..
            } => (*feature, *files, examples.clone()),
            issue => panic!("{issue:?}"),
        })
    };
    let [(Feature::SpecialFile, 6, special)] = &found(Severity::Blocker).collect::<Vec<_>>()[..]
    else {
        panic!("{:#?}", report.findings)
    };
    let known = [
        "/null", "/disk", "/af_unix", "/lx_fifo", "/lx_chr", "/lx_blk",
    ];
    assert!(special.len() == 5 && special.iter().all(|path| known.contains(&&path[..])));
    let info: Vec<_> = found(Severity::Info).collect();
    let carried = ["/link", "/far"].map(String::from).to_vec();
    assert_eq!(info, [(Feature::InterixSymlink, 2, carried)]);
    let message = report.findings.iter().find(|finding| {
        matches!(
            finding.issue,
            Issue::Unsupported {
                feature: Feature::SpecialFile,
                ..
            }
        )
    });
    let message = &message.unwrap().message;
    assert!(message.contains("Interix"), "{message}");
    let refused = plan(&model, &report, &index, &PlanOptions::default()).unwrap_err();
    let [
        Refusal::Files {
            blocker: Blocker::SpecialFile,
            files: 6,
            examples,
            ..
        },
    ] = &refused[..]
    else {
        panic!("{refused:?}")
    };
    assert_eq!(examples, special);

    // Without them, the volume is planned: the links as symlinks to where they led, one in
    // its inode and one in a block, and everything else as the regular file that it is.
    let volume = build(&scratch("ops-interix-links.img"), false);
    let model = open(&volume);
    let index = PathIndex::build(&model);
    let report = audit(&volume, &model, &index);
    assert_eq!(report.summary.blockers, 0, "{:#?}", report.findings);
    let planned: Ext4Plan<'_> = plan(&model, &report, &index, &PlanOptions::default()).unwrap();
    let noted = "Interix symlinks from ntfs-3g that become ext4 symlinks: 2";
    let warnings = &planned.budget.warnings;
    assert!(
        warnings.iter().any(|warning| warning == noted),
        "{warnings:?}"
    );
    let root = planned.inodes.iter().find(|inode| inode.ino == ROOT_INO);
    let Body::Directory { blocks, .. } = &root.unwrap().body else {
        panic!("{root:?}")
    };
    let inode = |name: &str| {
        let mut entries = blocks.iter().flatten();
        let entry = entries.find(|entry| entry.name == name).unwrap();
        let inode = planned.inodes.iter().find(|inode| inode.ino == entry.ino);
        assert_eq!(entry.kind, inode.unwrap().kind, "{name}");
        inode.unwrap()
    };
    let symlink = fswitch::ext4_plan::Kind::Symlink;
    let regular = fswitch::ext4_plan::Kind::Regular;
    let link = inode("link");
    let found = (link.kind, link.size, link.mode);
    assert_eq!(found, (symlink, near.len() as u64, 0o777));
    assert_eq!(link.body, Body::FastSymlink(near.as_bytes().into()));
    let link = inode("far");
    assert_eq!(
        (link.kind, link.size, link.immutable),
        (symlink, 484, false)
    );
    let Body::Extents(tree) = &link.body else {
        panic!("{link:?}")
    };
    let [block] = tree.blocks().collect::<Vec<_>>()[..] else {
        panic!("{tree:?}")
    };
    let staged = planned.staged.iter().find(|staged| staged.block == block);
    let Source::Bytes(target) = &staged.unwrap().source else {
        panic!("{staged:?}")
    };
    assert_eq!(&target[..], far.as_bytes());
    // The clusters that hold the link on NTFS are none that the symlink maps.
    let held = first_run(&model, named(&model, "far").record, AttrType::DATA, "");
    assert!(!held.contains(&block));
    assert!(
        planned
            .ntfs_allocated
            .iter()
            .any(|taken| taken.contains(&held.start))
    );
    for (name, contents) in system.iter().chain(&unmarked) {
        let file = inode(name);
        let found = (file.kind, file.size, file.immutable);
        assert_eq!(found, (regular, contents.len() as u64, true), "{name}");
    }
}

fn json(value: &impl serde::Serialize) -> serde_json::Value {
    serde_json::to_value(value).unwrap()
}

#[test]
fn tells_that_there_is_no_telling_whether_windows_is_hibernated() {
    let mut volume = common::fresh(&scratch("ops-hibernation.img"));
    let model = open(&volume);
    // A header cut short of its signature proves nothing either way.
    let hiberfil = small_file(16, file_ref(ROOT, 5), "hiberfil.sys", b"HIB");
    install(&mut volume, &model, &hiberfil);
    let model = open(&volume);
    assert_eq!(model.hibernation, Hibernation::Unknown);
    let report = audit(&volume, &model, &PathIndex::build(&model));
    let told = report.findings.iter().any(|finding| {
        let about = matches!(finding.issue, Issue::State) && finding.severity == Severity::Warning;
        about
            && finding
                .message
                .contains("no telling whether Windows is hibernated")
    });
    assert!(told, "{:#?}", report.findings);
}

#[test]
fn salvages_cloud_files_that_are_on_the_volume() {
    let mut volume = common::fresh(&scratch("ops-cloud.img"));
    let model = open(&volume);
    let root = file_ref(ROOT, 5);
    let file = |number, name, data: Vec<u8>| {
        let attributes = [standard_information(), file_name(root, name), data, cloud()];
        file_record(number, 0, &attributes)
    };
    // One file that OneDrive has downloaded, and one that it holds no more of than the size.
    let size = 4 * CLUSTER as u64;
    let records = [
        file(16, "hydrated.txt", resident(0x80, "", b"all here")),
        file(
            17,
            "placeholder.txt",
            non_resident(0x80, &[(None, 4)], size, size),
        ),
    ];
    for record in records {
        install(&mut volume, &model, &record);
    }

    let (report, extracted) = extract(&volume, "ops-cloud", false);
    let expected = [("hydrated.txt".to_string(), b"all here".to_vec())];
    assert_same(&extracted, &Files::from(expected));
    let [reparsed] = &report.reparse_points[..] else {
        panic!("{:?}", report.reparse_points)
    };
    assert_eq!(reparsed.path, "/hydrated.txt");
    assert!(
        reparsed.detail.contains("0x9000001a"),
        "{}",
        reparsed.detail
    );
    let [skipped] = &report.skipped[..] else {
        panic!("{:?}", report.skipped)
    };
    assert_eq!(
        (skipped.path.as_str(), skipped.reason),
        ("/placeholder.txt", SkipReason::ReparsePoint)
    );
}

#[test]
fn names_every_pair_of_claimants_and_counts_each_cluster_once() {
    let (mut volume, _) = populated();
    let model = open(&volume);
    let big = named(&model, "big.bin").record;
    // Two more files in big.bin's clusters, which overlap one another too, and a bad cluster
    // where all three lie.
    let stolen = first_run(&model, big, AttrType::DATA, "").start + 10;
    let size = 4 * CLUSTER as u64;
    for (record, name, lcn) in [(19, "first.bin", stolen), (20, "second.bin", stolen + 2)] {
        let attributes = [
            standard_information(),
            file_name(file_ref(ROOT, 5), name),
            non_resident(0x80, &[(Some(lcn), 4)], size, size),
        ];
        install(&mut volume, &model, &file_record(record, 0, &attributes));
    }
    mark_bad(&mut volume, &model, stolen + 3);

    let model = open(&volume);
    assert!(model.diagnostics.is_empty(), "{:?}", model.diagnostics);
    let report = audit(&volume, &model, &PathIndex::build(&model));
    let owner = |name: &str| claimant(&model, name, &format!("/{name}"));
    let (big, first, second) = (owner("big.bin"), owner("first.bin"), owner("second.bin"));
    let mut cross_links = Vec::new();
    let mut on_bad = Vec::new();
    for finding in &report.findings {
        match &finding.issue {
            Issue::CrossLink {
                lcn,
                clusters,
                claimants,
            } => cross_links.push((*lcn, *clusters, claimants.clone())),
            Issue::OnBadClusters {
                lcn,
                clusters,
                claimant,
            } => on_bad.push((*lcn, *clusters, claimant.clone())),
            _ => {}
        }
    }
    assert_eq!(
        cross_links,
        [
            (stolen, 4, [big.clone(), first.clone()]),
            (stolen + 2, 4, [big.clone(), second.clone()]),
            (stolen + 2, 2, [first.clone(), second.clone()]),
        ]
    );
    // Neither does the list of bad clusters pass for a claimant, nor does a long file hide
    // the others that lie on one.
    let bad = stolen + 3;
    assert_eq!(on_bad, [(bad, 1, big), (bad, 1, first), (bad, 1, second)]);
    let summary = report.summary;
    assert_eq!(summary.cross_linked_clusters, 6);
    assert_eq!((summary.unmarked_clusters, summary.leaked_clusters), (0, 0));
}

#[test]
fn names_both_claimants_of_cross_linked_clusters() {
    let (mut volume, _) = populated();
    let model = open(&volume);
    let big = named(&model, "big.bin").record;
    // A second file whose only run lies within big.bin's.
    let stolen = first_run(&model, big, AttrType::DATA, "").start + 10;
    let size = 4 * CLUSTER as u64;
    let attributes = [
        standard_information(),
        file_name(file_ref(ROOT, 5), "thief.bin"),
        non_resident(0x80, &[(Some(stolen), 4)], size, size),
    ];
    install(&mut volume, &model, &file_record(19, 0, &attributes));

    let model = open(&volume);
    assert!(model.diagnostics.is_empty(), "{:?}", model.diagnostics);
    let report = audit(&volume, &model, &PathIndex::build(&model));
    let cross_link = report
        .findings
        .iter()
        .find_map(|finding| match &finding.issue {
            Issue::CrossLink {
                lcn,
                clusters,
                claimants,
            } => Some((finding.severity, *lcn, *clusters, claimants.clone())),
            _ => None,
        });
    let claimants = [
        claimant(&model, "big.bin", "/big.bin"),
        claimant(&model, "thief.bin", "/thief.bin"),
    ];
    assert_eq!(
        cross_link,
        Some((Severity::Corruption, stolen, 4, claimants)),
        "{:#?}",
        report.findings
    );
    let summary = report.summary;
    assert_eq!(summary.cross_linked_clusters, 4);
    assert_eq!((summary.unmarked_clusters, summary.leaked_clusters), (0, 0));
}

#[test]
fn names_the_file_that_lies_on_a_bad_cluster() {
    let (mut volume, _) = populated();
    let model = open(&volume);
    let big = named(&model, "big.bin").record;
    let bad = first_run(&model, big, AttrType::DATA, "").start + 5;
    mark_bad(&mut volume, &model, bad);

    let model = open(&volume);
    assert!(model.diagnostics.is_empty(), "{:?}", model.diagnostics);
    let report = audit(&volume, &model, &PathIndex::build(&model));
    // The list of bad clusters itself only stands in a conversion's way, like the stream
    // `tag` does.
    assert_eq!(
        report.summary,
        Summary {
            corruptions: 1,
            blockers: 2,
            ..Summary::default()
        },
        "{:#?}",
        report.findings
    );
    let [on_bad, listed, _] = &report.findings[..] else {
        panic!("{:#?}", report.findings)
    };
    assert!(
        matches!(
            &on_bad.issue,
            Issue::OnBadClusters { lcn, clusters: 1, claimant: owner }
                if *lcn == bad && *owner == claimant(&model, "big.bin", "/big.bin")
        ),
        "{on_bad:?}"
    );
    assert!(
        matches!(listed.issue, Issue::BadClusters { clusters: 1 }),
        "{listed:?}"
    );
}

#[test]
fn holds_directory_indexes_against_the_mft() {
    let (mut volume, _) = populated();
    let model = open(&volume);
    // docs with an index that lists a file that is not there in place of note.txt.
    let docs = named(&model, "docs");
    let big = named(&model, "big.bin");
    let children = [
        (file_ref(big.record, big.sequence), "link.bin"),
        (file_ref(22, 1), "ghost.txt"),
        (file_ref(17, 1), "sub"),
    ];
    let own = file_ref(docs.record, docs.sequence);
    let record = directory_record(own, file_ref(ROOT, 5), "docs", &children);
    install(&mut volume, &model, &record);

    let model = open(&volume);
    assert!(model.diagnostics.is_empty(), "{:?}", model.diagnostics);
    let report = audit(&volume, &model, &PathIndex::build(&model));
    let [missing, stale, _] = &report.findings[..] else {
        panic!("{:#?}", report.findings)
    };
    let directory = docs.record;
    assert!(
        matches!(
            &missing.issue,
            Issue::MissingIndexEntry { directory: parent, record: 16, path }
                if *parent == directory && path == "/docs/note.txt"
        ),
        "{missing:?}"
    );
    assert!(
        matches!(
            &stale.issue,
            Issue::StaleIndexEntry { directory: parent, record: 22, path }
                if *parent == directory && path == "/docs/ghost.txt"
        ),
        "{stale:?}"
    );
    assert_eq!(report.summary.corruptions, 2);
}

#[test]
fn holds_index_entries_against_the_directory_they_lie_in() {
    let (mut volume, _) = populated();
    let model = open(&volume);
    // docs with an index that lists link.bin twice, and note.txt under a key that names
    // record 99 as its directory.
    let docs = named(&model, "docs");
    let big = named(&model, "big.bin");
    let link = (file_ref(big.record, big.sequence), "link.bin");
    let children = [
        link,
        link,
        (file_ref(16, 1), "note.txt"),
        (file_ref(17, 1), "sub"),
    ];
    let own = file_ref(docs.record, docs.sequence);
    let mut record = directory_record(own, file_ref(ROOT, 5), "docs", &children);
    let name = utf16("note.txt");
    let key = record.windows(name.len()).position(|bytes| bytes == name);
    put(
        &mut record,
        key.unwrap() - 0x42,
        file_ref(99, 1).to_le_bytes(),
    );
    install(&mut volume, &model, &record);

    let model = open(&volume);
    assert!(model.diagnostics.is_empty(), "{:?}", model.diagnostics);
    let report = audit(&volume, &model, &PathIndex::build(&model));
    let [misplaced, duplicate, _] = &report.findings[..] else {
        panic!("{:#?}", report.findings)
    };
    let directory = docs.record;
    assert!(
        matches!(
            &misplaced.issue,
            Issue::MisplacedIndexEntry { directory: lies_in, record: 16, path, parent: 99, parent_sequence: 1 }
                if *lies_in == directory && path == "/docs/note.txt"
        ),
        "{misplaced:?}"
    );
    assert!(
        matches!(
            &duplicate.issue,
            Issue::DuplicateIndexEntry { directory: lies_in, record, path }
                if *lies_in == directory && *record == big.record && path == "/docs/link.bin"
        ),
        "{duplicate:?}"
    );
    assert_eq!(report.summary.corruptions, 2);
}

#[test]
fn reconciles_bitmap_with_runs_both_ways() {
    let (mut volume, _) = populated();
    let model = open(&volume);
    let big = named(&model, "big.bin").record;
    let bitmap = stream_offset(&model, BITMAP, AttrType::DATA, "");
    let mut flip = |lcn: u64| volume.0[bitmap + lcn as usize / 8] ^= 1 << (lcn % 8);
    // One of big.bin's clusters freed, and two clusters allocated that nothing owns.
    let unmarked = first_run(&model, big, AttrType::DATA, "").start + 3;
    let free = model.bitmap.as_ref().unwrap().free_extents().last();
    let leaked = free.unwrap().start + 5;
    [unmarked, leaked, leaked + 1]
        .into_iter()
        .for_each(&mut flip);

    let model = open(&volume);
    assert!(model.diagnostics.is_empty(), "{:?}", model.diagnostics);
    let report = audit(&volume, &model, &PathIndex::build(&model));
    assert_eq!(
        report.summary,
        Summary {
            warnings: 1,
            corruptions: 1,
            blockers: 1,
            unmarked_clusters: 1,
            leaked_clusters: 2,
            ..Summary::default()
        },
        "{:#?}",
        report.findings
    );
    let found = |wanted: Severity| {
        let mut findings = report.findings.iter();
        findings.find(|finding| finding.severity == wanted).unwrap()
    };
    assert!(
        matches!(
            &found(Severity::Corruption).issue,
            Issue::Unmarked { lcn, clusters: 1, claimant: owner }
                if *lcn == unmarked && *owner == claimant(&model, "big.bin", "/big.bin")
        ),
        "{:?}",
        found(Severity::Corruption)
    );
    assert!(
        matches!(
            found(Severity::Warning).issue,
            Issue::Leak { lcn, clusters: 2 } if lcn == leaked
        ),
        "{:?}",
        found(Severity::Warning)
    );
}

#[test]
fn routes_cycles_and_orphans_to_lost_and_found() {
    let (mut volume, files) = populated();
    let model = open(&volume);
    // Two directories that hold one another, one of them a file as well, and a file in a
    // directory that does not exist.
    let (a, b) = (file_ref(19, 1), file_ref(20, 1));
    let in_a = [(b, "b"), (file_ref(21, 1), "inside.txt")];
    let records = [
        directory_record(a, b, "a", &in_a),
        directory_record(b, a, "b", &[(a, "a")]),
        small_file(21, a, "inside.txt", b"in a loop"),
        small_file(22, file_ref(999, 1), "orphan.txt", b"lost"),
    ];
    for record in records {
        install(&mut volume, &model, &record);
    }

    let model = open(&volume);
    assert!(model.diagnostics.is_empty(), "{:?}", model.diagnostics);
    let index = PathIndex::build(&model);
    assert_eq!(index.cycles, [[19, 20]]);
    let orphans = index.orphans.iter();
    let orphans: Vec<_> = orphans.map(|&node| index.path(node)).collect();
    assert_eq!(orphans, ["/lost+found/#999/orphan.txt"]);

    let report = audit(&volume, &model, &index);
    let corruptions = report.findings.iter();
    let corruptions: Vec<_> = corruptions
        .filter(|finding| finding.severity == Severity::Corruption)
        .collect();
    assert!(
        matches!(
            &corruptions[..],
            [first, second] if matches!(
                (&first.issue, &second.issue),
                (Issue::Orphan { record: 22, path }, Issue::Cycle { records })
                    if path == "/lost+found/#999/orphan.txt" && records[..] == [19, 20]
            )
        ),
        "{corruptions:#?}"
    );

    // The cycle is cut above its first member, which keeps what lies in it.
    let (report, extracted) = extract(&volume, "ops-cycle", false);
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    let mut expected = files;
    expected.insert("lost+found/#999/orphan.txt".into(), b"lost".into());
    expected.insert("lost+found/#20/a/inside.txt".into(), b"in a loop".into());
    assert_same(&extracted, &expected);
    assert!(scratch("ops-cycle/lost+found/#20/a/b").is_dir());
}

#[test]
fn salvages_through_a_corrupt_index() {
    let (mut volume, files) = populated();
    let model = open(&volume);
    let listed = find(&model, &PathIndex::build(&model), &FindFilter::default()).len();
    // The one index block of the root directory, torn.
    let block = stream_offset(&model, ROOT, AttrType::INDEX_ALLOCATION, "$I30");
    volume.0[block + 510] ^= 0xFF;

    let model = open(&volume);
    let index = PathIndex::build(&model);
    let report = audit(&volume, &model, &index);
    let [finding] = &report.findings[..report.findings.len() - 1] else {
        panic!("{:#?}", report.findings)
    };
    assert_eq!(finding.severity, Severity::Corruption);
    // Every name in the root was in that block, the root's own among them.
    let in_root = index.children(0).len() + 1;
    assert!(
        matches!(
            &finding.issue,
            Issue::DamagedIndex { directory: ROOT, path, unlisted }
                if path == "/" && *unlisted == in_root
        ),
        "{finding:?}"
    );

    // Paths come from the MFT, which is none the worse for it.
    assert_eq!(find(&model, &index, &FindFilter::default()).len(), listed);
    let (report, extracted) = extract(&volume, "ops-index", false);
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    assert_same(&extracted, &files);
}

#[test]
fn salvages_a_volume_whose_mft_record_is_lost() {
    let (clean, files) = populated();
    let model = open(&clean);
    let records = info(&model).mft_records;
    let record = record_offset(&model, 0);
    let data = attribute_offset(&clean, record, 0x80);
    // Record 0 torn, then whole but for a $DATA that is neither resident nor not, then for one
    // whose sizes are far beyond its runs: the bits to flip, and how many reports that makes.
    // The bootstrap and the mirror check each make one, and the scan one of what it cannot
    // parse.
    let cases: [(&[(usize, u8)], u64); 3] = [
        (&[(record + 510, 0xFF)], 3),
        (&[(data + 8, 3)], 3),
        (&[(data + 51, 1), (data + 59, 1)], 2),
    ];
    for (flips, reports) in cases {
        let mut volume = MemReader(clean.0.clone());
        for &(at, bits) in flips {
            volume.0[at] ^= bits;
        }
        let model = open(&volume);
        let report = audit(&volume, &model, &PathIndex::build(&model));
        // $MFTMirr stands in for the record, so that the clusters all still have their owners
        // and $MFT its size.
        let summary = report.summary;
        assert_eq!(summary.corruptions, reports, "{:#?}", report.findings);
        assert_eq!((summary.unmarked_clusters, summary.leaked_clusters), (0, 0));
        assert_eq!(info(&model).mft_records, records);

        let (report, extracted) = extract(&volume, "ops-mirror", false);
        assert!(report.skipped.is_empty(), "{:?}", report.skipped);
        assert_same(&extracted, &files);
    }
}

#[test]
fn rescues_the_clusters_around_a_bad_sector() {
    let (volume, mut files) = populated();
    let model = open(&volume);
    let big = named(&model, "big.bin").record;
    // One sector in the third cluster of big.bin.
    let bad = (first_run(&model, big, AttrType::DATA, "").start + 2) * CLUSTER as u64 + 512;
    let volume = BadSectors {
        volume,
        bad: bad..bad + 512,
    };

    // Asked to carry on, salvage loses that cluster and not a byte more, and says so.
    let (report, extracted) = extract(&volume, "ops-bad-skipped", true);
    let lost = 2 * CLUSTER..3 * CLUSTER;
    for name in ["big.bin", "docs/link.bin"] {
        files.get_mut(name).unwrap()[lost.clone()].fill(0);
    }
    assert_same(&extracted, &files);
    let bad_range = BadRange {
        path: "big.bin".into(),
        offset: lost.start as u64,
        len: CLUSTER as u64,
    };
    assert_eq!(report.bad_ranges, [bad_range]);
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);

    // Otherwise the file is left out whole, rather than extracted with a silent gap.
    let (report, extracted) = extract(&volume, "ops-bad", false);
    files.remove("big.bin");
    files.remove("docs/link.bin");
    assert_same(&extracted, &files);
    assert!(report.bad_ranges.is_empty());
    let [skipped] = &report.skipped[..] else {
        panic!("{:?}", report.skipped)
    };
    assert_eq!(
        (skipped.path.as_str(), skipped.record, skipped.reason),
        ("/big.bin", Some(big), SkipReason::Unreadable)
    );
}

#[test]
fn never_writes_outside_the_output_directory() {
    let mut volume = common::fresh(&scratch("ops-hostile.img"));
    let model = open(&volume);
    let root = file_ref(ROOT, 5);
    let (dotdot, link) = (file_ref(17, 1), file_ref(20, 1));
    // A directory that claims to be a symbolic link to somewhere else entirely.
    let attributes = [
        standard_information(),
        file_name(root, "evil"),
        index_root(link, &[]),
        symlink("\\??\\C:\\Windows"),
    ];
    let mut evil = file_record(20, 0, &attributes);
    evil[22] |= 2;
    let records = [
        small_file(16, root, "..", b"a file"),
        directory_record(dotdot, root, "..", &[]),
        small_file(18, dotdot, "escape.txt", b"in a directory"),
        small_file(19, root, "../../escape.txt", b"separators"),
        evil,
        small_file(21, link, "inside.txt", b"behind a link"),
        small_file(22, root, ".", b"the directory itself"),
        small_file(23, root, "a\0b", b"a terminator"),
    ];
    for record in records {
        install(&mut volume, &model, &record);
    }

    // The output directory is all there is in its parent, before and after.
    let parent = scratch("ops-hostile");
    let _ = fs::remove_dir_all(&parent);
    fs::create_dir(&parent).unwrap();
    let (report, extracted) = extract(&volume, "ops-hostile/out", false);
    let around: Vec<_> = fs::read_dir(&parent).unwrap().collect();
    assert_eq!(around.len(), 1, "{around:?}");

    // Each name is defused, and the two that defuse to the same are told apart. NTFS's own
    // files, the only others on the volume, stay behind.
    let expected = [
        ("_..", &b"a file"[..]),
        ("_..~2/escape.txt", b"in a directory"),
        (".._.._escape.txt", b"separators"),
        ("evil/inside.txt", b"behind a link"),
        ("_.", b"the directory itself"),
        ("a\u{FFFD}b", b"a terminator"),
    ];
    let expected = expected.map(|(name, contents)| (name.to_string(), contents.to_vec()));
    assert_same(&extracted, &Files::from(expected));
    // `tree` found a plain directory where the link would have been, which is on record as
    // extracted, not as left out.
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    let [reparsed] = &report.reparse_points[..] else {
        panic!("{:?}", report.reparse_points)
    };
    assert_eq!((reparsed.path.as_str(), reparsed.record), ("/evil", 20));
    assert!(reparsed.detail.contains("symlink"), "{}", reparsed.detail);

    // Nor is anything written into a directory that holds something already.
    let model = open(&volume);
    let options = SalvageOptions {
        out_dir: parent,
        skip_bad_sectors: false,
        include_system: false,
    };
    let refused = salvage(&volume, &model, &PathIndex::build(&model), &options);
    assert!(refused.is_err());
}
