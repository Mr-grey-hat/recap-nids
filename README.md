# RECAP-NIDS

[![Code licence: Apache-2.0](https://img.shields.io/badge/code%20licence-Apache--2.0-blue)](LICENSE)
[![Labels licence: CC BY-NC-SA 4.0](https://img.shields.io/badge/labels%20licence-CC%20BY--NC--SA%204.0-lightgrey)](LICENSE-DATA)
[![Python 3.11](https://img.shields.io/badge/python-3.11-3776AB)](environment.yml)
[![NFStream 6.5.3](https://img.shields.io/badge/NFStream-6.5.3-orange)](environment.yml)
[![Platform: Linux](https://img.shields.io/badge/platform-Linux-informational)](#requirements)
[![Labels pack DOI](https://img.shields.io/badge/DOI-10.7910%2FDVN%2FMQPG4B-blue)](https://doi.org/10.7910/DVN/MQPG4B)

**RE**built from **CAP**tures. RECAP-NIDS rebuilds five network intrusion detection datasets from their original packet captures
and attaches an evidence-based label to every flow.

| Dataset | Capture units | Capture size | Flows |
|---|---:|---:|---:|
| CIC-IDS2017 | 5 | 52 GB | 2,031,132 |
| CSE-CIC-IDS2018 | 4,456 | 600 GB | 64,404,178 |
| CIC-DDoS2019 | 965 | 193 GB | 70,754,715 |
| UNSW-NB15 | 80 | 106 GB | 2,059,679 |
| CIC-IoT2023 | 309 | 583 GB | 140,279,624 |

The flow counts include the 73,804 flows of byte-identical duplicate capture files in CSE-CIC-IDS2018 (38,498) and UNSW-NB15
(35,306). Without them, the five datasets hold 279,455,524 flows.

The method and its validation are described in the accompanying article. This repository holds the rebuild package; the
labels are in the labels pack on Harvard Dataverse.

## Labels pack

[doi:10.7910/DVN/MQPG4B](https://doi.org/10.7910/DVN/MQPG4B). One archive per dataset,
`recap_nids_labels_<DATASET>.zip`, with three Parquet blocks that join on `canonical_flow_id`:

| Block | Content |
|---|---|
| `identity` | flow id, capture unit, 5-tuple, start and end time, duration |
| `labels` | publisher label, corrected label, label status, reason and evidence |
| `splits` | duplicate group, stratified group 5-fold, hold-out and time-blocked splits |

`recap_nids_labels_review_sample.zip` holds the review sample of the article, and `recap_nids_labels_review_rules.zip` a further
sample of 30 flows for each of eight second-pass labelling rules, reviewed in the same way. Every column, status and reason code is listed in
[docs/LABELS.md](docs/LABELS.md).
The rebuilt flow features are defined column by column in [contracts/](contracts/).

## Installation

Linux with conda, and about 1.5 TB of storage for the captures of all five datasets.

```
conda env create -f environment.yml
conda activate recap-nids
```

The environment pins NFStream 6.5.3. The flow identifiers depend on it, and other versions are rejected.

## Usage

1. **Download the packet captures** from their publishers (Canadian Institute for Cybersecurity for the CIC datasets,
   UNSW for UNSW-NB15). Any folder layout is accepted.
2. **Download all files of the labels pack** into one folder, then join, verify and extract it:
   ```
   python tools/join_labels_pack.py /data/downloads/labels --extract /data/labels
   ```
3. **Run the rebuild:**
   ```
   python run.py --work /data/nids_work --download /data/downloads/CSE-CIC-IDS2018 \
                 --labels /data/labels/recap_nids_labels --dataset CSE_CIC_IDS2018 --threads 16
   ```
   `--dataset all` rebuilds all five datasets. The output is written to `/data/nids_work/release/<DATASET>/`. An interrupted
   run resumes where it stopped.

## Tests

```
python -m unittest discover -s tests
```

## Licence

- The rebuild package is licensed under the Apache License 2.0 ([LICENSE](LICENSE)).
- The labels pack is licensed under the Creative Commons Attribution-NonCommercial-ShareAlike 4.0 International License,
  CC BY-NC-SA 4.0 ([LICENSE-DATA](LICENSE-DATA)).

## Citation

Work that uses RECAP-NIDS should cite the accompanying article, the labels pack and this rebuild package, together with the
original papers of the five datasets. [CITATION.cff](CITATION.cff) holds the same information in machine-readable form.

Labels pack (Harvard Dataverse):

```bibtex
@dataset{gaur2026recapnids_labels,
  author    = {Gaur, Ateendra and Singh, Aakash and Kumar, V. Anil},
  title     = {{RECAP-NIDS} labels pack: flow identities, labels and splits of five network intrusion detection datasets rebuilt from their packet captures},
  year      = {2026},
  publisher = {Harvard Dataverse},
  version   = {1.0.0},
  doi       = {10.7910/DVN/MQPG4B},
  url       = {https://doi.org/10.7910/DVN/MQPG4B}
}
```

Rebuild package (this repository):

```bibtex
@software{gaur2026recapnids_package,
  author  = {Gaur, Ateendra and Singh, Aakash and Kumar, V. Anil},
  title   = {{RECAP-NIDS}: five network intrusion detection datasets rebuilt from their packet captures},
  year    = {2026},
  version = {1.0.0},
  license = {Apache-2.0},
  url     = {https://github.com/Mr-grey-hat/recap-nids}
}
```
