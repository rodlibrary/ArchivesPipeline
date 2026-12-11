# Third-party license inventory

## Incorporated source

| Component | License and attribution |
| --- | --- |
| XSLT Processor v1.1 | The two adapted report stylesheets retain LGPL 2.1 or later and Seth Shaw's copyright. See the [upstream notice](incorporated/xslt-processor-v1.1/UPSTREAM-NOTICE.txt), [LGPL 2.1 text](texts/LGPL-2.1.txt), and [source and change record](incorporated/xslt-processor-v1.1/PROVENANCE.md). |
| FITS configuration | The [DROID-focused profile](../fits/config/fits-droid.xml) adapts the [original FITS configuration](../fits/tools/fits-1.6.0/xml/fits.xml). See the FITS license evidence below. |

## Bundled with FITS 1.6.0

The bundle retains its original [Licenses](../fits/tools/fits-1.6.0/Licenses/) and [Notices](../fits/tools/fits-1.6.0/Notices/). These also cover additional libraries such as Commons, HttpComponents, Log4j, Jaxen, JDOM, JNA, SLF4J, StAX, Woodstox, and Xerces. [FITS release](https://github.com/fitstool/fits/releases/tag/1.6.0)

| Component | License and attribution |
| --- | --- |
| FITS 1.6.0 | The [original tagged license](bundled/fits-1.6.0/UPSTREAM-LICENSE.txt) is LGPL 2.1. The [tagged POM](https://github.com/fitstool/fits/blob/1.6.0/pom.xml) and [Java header](https://github.com/fitstool/fits/blob/1.6.0/src/main/java/edu/harvard/hul/ois/fits/Fits.java) declare Apache 2.0. The header credits The President and Fellows of Harvard College, 2016. The license declarations differ. |
| DROID 6.5.2 | BSD 3-Clause, copyright © 2016 The National Archives. See the [original FITS vendor notice](../fits/tools/fits-1.6.0/Licenses/DROID-License.txt) and [tagged upstream license](bundled/fits-1.6.0/DROID-6.5.2-LICENSE.txt). |
| JHOVE 1.26.1 | [Original LGPL 2.1 or later notice](../fits/tools/fits-1.6.0/Licenses/JHOVE-License.txt). |
| ExifTool 12.50 | [Original copyright and licensing notice](../fits/tools/fits-1.6.0/tools/exiftool/perl/README). ExifTool is licensed under the same terms as Perl, documented by FITS as GPL 1 or later or the Artistic License. [FITS license details](https://github.com/fitstool/fits/tree/1.6.0#license-details) |
| jpylyzer 2.1.0 | [Original notice](bundled/fits-1.6.0/jpylyzer-2.1.0-LICENSE.txt), [LGPL 3 text](texts/LGPL-3.0.txt), and [GPLv3 text referenced by LGPL 3](../LICENSE). Its Windows bundle includes [CPython 3.7.5](bundled/fits-1.6.0/CPython-3.7.5-LICENSE.txt), [OpenSSL 1.1.1d](bundled/fits-1.6.0/OpenSSL-1.1.1d-LICENSE.txt), and Microsoft runtime DLLs whose redistribution terms are unverified here. |
| MediaInfo 22.09 and ZenLib 0.4.39 | [MediaInfo vendor license](../fits/tools/fits-1.6.0/Licenses/MEDIAINFO-License.txt) and [notice](../fits/tools/fits-1.6.0/Notices/MEDIAINFO-Notice.txt). Platform-specific notices, including those for ZenLib, remain unverified. |
| Windows `file` 5.03 | [Original GnuWin32 COPYING](../fits/tools/fits-1.6.0/tools/file_utility_windows/contrib/file/5.03/file-5.03-src/COPYING). Exact regex and zlib DLL builds remain unverified. |
| Apache Tika 2.6.0 | [Original Apache 2.0 license](bundled/fits-1.6.0/Tika-2.6.0-LICENSE.txt), [upstream notice](bundled/fits-1.6.0/Tika-2.6.0-NOTICE.txt), and [FITS vendor notice](../fits/tools/fits-1.6.0/Notices/TIKA-Notice.txt). |
| Saxon-HE 11.4 and 9.8.0-8 | MPL 2.0. [FITS vendor notice](../fits/tools/fits-1.6.0/Licenses/SAXON-LICENSE.txt) · [Saxonica terms](https://www.saxonica.com/html/license/terms.html) |
| NLNZ Metadata Extraction Tool | [Original Apache 2.0 license](../fits/tools/fits-1.6.0/Licenses/NZMETOOL-License.txt). Its bundled dependencies carry separate terms, including proprietary Aspose.Words 15.7.0, whose redistribution permission is unverified. |
| embARC 0.2 | [Original public-domain declaration](../fits/tools/fits-1.6.0/Licenses/EMBARC-LICENSE.txt) and [CC0 1.0 text](texts/CC0-1.0.txt). |
| FFIdent and parser dependencies | FITS lists FFIdent as LGPL. The exact grant and version are unverified. DROID and Tika include Junrar 4.0.0 and 7.5.3 under UnRAR terms. The vendor notices do not establish complete artifact-level coverage. [FITS license details](https://github.com/fitstool/fits/tree/1.6.0#license-details) · [Junrar 4.0.0 terms](https://central.sonatype.com/artifact/com.github.junrar/junrar/4.0.0) · [Junrar 7.5.3 terms](https://central.sonatype.com/artifact/com.github.junrar/junrar/7.5.3) |

## Externally installed

| Component | License and attribution |
| --- | --- |
| Python 3.10+ and `hashlib` | `hashlib` is part of the standard library. [Original CPython 3.10.0 license and notices](external/CPython-3.10.0-LICENSE.txt). |
| lxml | Unpinned. [Original license inventory](external/lxml/LICENSES.txt) and [BSD](external/lxml/BSD.txt), [ElementTree](external/lxml/elementtree.txt), and [test-runner GPL](external/lxml/GPL.txt) texts. |
| bagit-python | Unpinned. [Upstream public-domain dedication excerpt](external/bagit-python-NOTICE.rst) and [CC0 1.0 text](texts/CC0-1.0.txt). |
| Microsoft Defender | Optional use of the installed Windows scanner under Microsoft's product terms. [Microsoft documentation](https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus) |
| Java runtime | FITS uses an externally installed runtime under the terms of the selected Java distribution. [FITS system requirements](https://github.com/fitstool/fits/tree/1.6.0#system-requirements) |

## Historical references

| Component | License and attribution |
| --- | --- |
| Data Accessioner | Ingest workflow and XML vocabulary reference. [Original LGPL 2.1 or later notice](historical/Data-Accessioner-NOTICE.md). |
| DAFixity | Fixity workflow reference. [Original GPL 3 or later notice](historical/DAFixity-NOTICE.md). |
| DART | BagIt workflow reference. [Original BSD 2-Clause license](historical/DART-LICENSE.txt). |
| OpenShield and MalwareBazaar | Historical hash-check feature and external data service. OpenShield's provenance and terms are unverified. [MalwareBazaar service terms](https://abuse.ch/terms-of-use/) |
