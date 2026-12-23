# Archives Pipeline

Archives Pipeline ingests and verifies files, identifies formats, generates accession reports, and optionally creates BagIt packages. It bundles FITS 1.6.0 and uses its DROID integration for format identification. Python handles ingest and fixity, lxml runs the adapted XSLT Processor report stylesheets, and bagit-python supports packaging and validation. On Windows, the pipeline can invoke the installed Microsoft Defender. Data Accessioner, DAFixity, and DART are workflow references.

[Installation](install/INSTALLATION.md) · [How to Use](HOW_TO_USE.md) · [Developer Options](DEVELOPER_OPTIONS.md)

---

## Application Interface

The Archives Pipeline provides a unified graphical interface
for digital preservation, with selectable processing steps,
resumable processing, progress monitoring, and status reporting.

<img width="865" height="1050" alt="GUI-SS" src="https://github.com/user-attachments/assets/b16e4e5b-5240-4167-a8fc-396adfbc12fe" />


## Ingest
- Transfers files from disks onto a file server
- Output: XML file and the full directory from the input
- How the function works:
    - Recursively copies or moves files from the input directory
    - Preserves the original file timestamps
    - Generates SHA-256 checksums and XML/PREMIS metadata
    - Recreates the full directory structure from the input directory
- Sample output:
  <img width="1851" height="961" alt="image" src="https://github.com/user-attachments/assets/ab99a52b-f137-463c-a2c8-50fc3f217ce1" />



## FITS
- Identifies file formats and extracts technical metadata
- Uses the bundled FITS 1.6.0 distribution with the project's DROID-focused configuration
- Records PRONOM/PUID format identification when available


## XSLT reports
- Parses the XML report from the accession process
- Output: CSV and HTML reports
- How the function works:
    - Transforms the XML report into CSV and HTML reports
    - Includes file metadata and checksums

**Metadata Output Fields**

The CSV report contains one row per file with the following information:

| Field                                           | Description                                       |
| ----------------------------------------------- | ------------------------------------------------- |
| `directory path`, `file name`, `file extension` | File location, name, and extension.               |
| `last modified`, `size (bytes)`                 | Original last modified date (UTC) and file size.  |
| `SHA-256`, `MD5`                                | Checksums used to verify file integrity.          |
| `file format`, `format version`                 | File format and version identified by FITS.       |
| `format registry key/PUID`, `MIME Type`         | Standard identifiers describing file formats.     |
| `Identified By`, `ID Warning`                   | Format identification tool and recorded warnings. |

- Sample output
    - CSV:
      <img width="1780" height="193" alt="image" src="https://github.com/user-attachments/assets/77c7f8d0-6a58-4055-b66a-3265235e2fa6" />

    - HTML:
      <img width="1067" height="753" alt="image" src="https://github.com/user-attachments/assets/5d7a0d46-17ff-4af4-b8e2-a08285e9ab39" />

## Fixity Verification
- Uses Python's `hashlib` to validate file checksums against the accession metadata
- Output: CSV and log report
- How the function works:
    - Recalculates SHA-256 checksums and compares them with the stored values
    - Reports matching, modified, missing, or unreadable files
- Historical MD5 accessions remain verifiable using their recorded checksums.
- Sample output
    - CSV:
      <img width="1835" height="187" alt="image" src="https://github.com/user-attachments/assets/ffa76b3e-831a-4ee8-b93e-696a1bee9067" />
      
    - Log:
      <img width="1702" height="447" alt="image" src="https://github.com/user-attachments/assets/84d3776e-263b-4120-8636-235ba5fe3c7a" />

## Virus scanning

- Uses Microsoft Defender on Windows for an optional antivirus scan before ingest.
- If Microsoft Defender is unavailable, processing can continue without antivirus scanning.
- Other antivirus scanners are not currently supported. See [Developer Options](DEVELOPER_OPTIONS.md) for instructions on integrating a different antivirus scanner.

## Bagging function (optional)
- Packages files and metadata using BagIt with SHA-256 manifests and tag manifests.
- Supports generic and APTrust bags.
- Bag validation and TAR serialization can also be run when needed.

## Resume / Status
- Processing steps can be selected and run separately.
- The pipeline keeps a status file so users can return later and continue unfinished processing.

## Using files in an AWS S3 bucket

The pipeline does not connect to AWS directly. It can read files from an S3 bucket that is mapped as a drive or folder on your computer.

**Recommended workflow**

1. Set **Input Directory** to the folder on the mapped bucket.
2. Set **Output Directory** to a local disk with enough free space for the whole accession, plus a second copy if you create a TAR.
3. Leave **Move files instead of copy** unselected so the originals stay in the bucket.
4. Run the steps you need, and check the fixity results.
5. Upload the finished accession folder with [rclone](https://rclone.org/), then compare the two copies:

   ```sh
   rclone copy "path/to/output/ACCESSION" "remote:bucket/ACCESSION"
   rclone check "path/to/output/ACCESSION" "remote:bucket/ACCESSION"
   ```

Try a small test collection first.

**File dates:** S3 shows the upload date as an object's last modified date. `rclone copy` keeps the original date in the object's metadata, but `aws s3 sync` and `aws s3 cp` do not. Files that were uploaded without their original dates will show the upload date when the pipeline reads them.

**Saving output directly to the bucket**

| Mapping method | Use as input | Use as output |
| --- | --- | --- |
| rclone mount | Yes | Yes, except TAR. Use `--vfs-cache-mode writes` or `full`. |
| Amazon S3 File Gateway | Expected to work; not tested | Expected to work except TAR; not tested |
| Mountpoint for Amazon S3 | May work; not tested | No. It cannot modify existing files. |

- **TAR creation fails** on these mappings because it needs hard links, which they do not support. APTrust uploads require a TAR, so use a local Output Directory for them.
- **Bagging** moves every file into a `data/` folder, which can make S3 rewrite each object. An interrupted run can leave a partly built bag, with no automatic rollback.
- **Uploads can lag behind the pipeline.** Wait for them to finish before disconnecting. A fixity check may read the local cache instead of the copy in S3.

**Speed, cost and archived files**

- Ingest, fixity, bagging and validation each read every file in full. Running them on a mapped bucket can be slow and add AWS charges.
- Restore files from S3 Glacier Flexible Retrieval or Deep Archive before processing them.

The rclone results come from a small test on Linux with an emulated S3 bucket. Windows, Microsoft Defender scanning of mapped drives, and a live AWS bucket have not been tested.

## License

First-party Archives Pipeline code is licensed under [GNU GPL v3.0](LICENSE). Third-party components retain their original terms. See the [third-party licenses](licenses/README.md).

## Contributors

- **Quinn Hamilton** — Started the project.
- **Will Palma** — Contributed to project development.
- **Bilal Baig** — Contributed to project development.
