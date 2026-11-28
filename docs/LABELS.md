# RECAP-NIDS labels pack: data dictionary

The labels pack holds, for each dataset, three blocks of Parquet files that join on `canonical_flow_id`:

| Block | Content |
|---|---|
| `identity` | canonical_flow_id, dataset, capture unit, NFStream flow id, 5-tuple, start and end time (µs), duration (ms), NFStream expiration id |
| `labels` | publisher label, corrected label, status, reason and evidence columns (below) |
| `splits` | duplicate group and size, stratified group 5-fold (`fold_strat`), 70/15/15 hold-out (`split_strat`), time-blocked split (`split_time`, `split_unit_rank`) |

`review_sample/` holds the stratified sample of the blind label review: the sampled flows with their labels, the packet evidence of each flow, the reviewers' inputs and their decisions (see `review_sample/README.md`). The separate archive `recap_nids_labels_review_rules.zip` holds, in `review_rules/` with the same layout, a further 30 flows for each of eight second-pass labelling rules that the stratified sample does not reach.

## Identity block

| Column | Meaning |
|---|---|
| `canonical_flow_id` | Key of the flow in all blocks: the lowercase hex sha256 of `dataset`, `unit_id` and `nfstream_id` (in decimal), separated by the byte 0x1f. |
| `dataset` | Dataset name, as in the archive name. |
| `unit_id` | Capture unit of the flow, as listed in `catalog/CATALOG.csv` of the rebuild package. |
| `nfstream_id` | NFStream flow id within the capture unit. Ids count from 0 in the order in which NFStream emits the flows. |
| `src_ip`, `src_port` | Address and port of the sender of the flow's first packet. Ports are 0 for protocols other than TCP and UDP. |
| `dst_ip`, `dst_port` | Address and port of the receiver of the flow's first packet. |
| `protocol` | IP protocol number, for example 1 for ICMP, 6 for TCP and 17 for UDP. |
| `start_time_us`, `end_time_us` | Times of the flow's first and last packet, in microseconds since the Unix epoch (UTC). NFStream records milliseconds, so the last three digits are always zero. |
| `bidirectional_duration_ms` | Flow duration in milliseconds, equal to (`end_time_us` - `start_time_us`) / 1000. |
| `expiration_id` | Reason the flow ended. 0: idle timeout (120 s) or end of the capture. 1: active timeout (1,800 s). 2: TCP connection split, where a new SYN arrived after a completed handshake, a FIN or a RST. |

## Label statuses

| Status | Meaning |
|---|---|
| `VERIFIED` | The deciding evidence supports one class. Other sources can disagree, for example a publisher label that the corrected releases overrule; the publisher label then stays in its own column. |
| `CORRECTED` | An explicit rule sets the class. It replaces a contradicted label or supplies a missing one. |
| `AMBIGUOUS` | The evidence is partial or contradictory (for example, one record fits several flows). The flow keeps a class where one source provides it, but that class should not serve as a reference label. |
| `CONFLICTING_EVIDENCE` | The evidence is contradictory (sources disagree, or the label contradicts the documented schedule). Handled as AMBIGUOUS. |
| `QUESTIONABLE` | The evidence is weak (for example a single source). Handled as AMBIGUOUS. |
| `UNRESOLVED` | No evidence decides the class; corrected_label is empty. Such flows must not be counted as benign. |

VERIFIED and CORRECTED labels can be used as reference labels. AMBIGUOUS, CONFLICTING_EVIDENCE and QUESTIONABLE labels carry reduced confidence. UNRESOLVED flows have no corrected label.

| Dataset | Flows | VERIFIED | CORRECTED | AMBIGUOUS | CONFLICTING_EVIDENCE | QUESTIONABLE | UNRESOLVED |
|---|---:|---:|---:|---:|---:|---:|---:|
| CIC-IDS2017 | 2,031,132 | 1,978,901 | 50,046 | 0 | 31 | 1,531 | 623 |
| CSE-CIC-IDS2018 | 64,404,178 | 61,927,212 | 2,078,897 | 0 | 9,130 | 0 | 388,939 |
| CIC-DDoS2019 | 70,754,715 | 69,710,755 | 1,036,669 | 645 | 333 | 0 | 6,313 |
| UNSW-NB15 | 2,059,679 | 2,008,832 | 43,642 | 763 | 1,395 | 0 | 5,047 |
| CIC-IoT2023 | 140,279,624 | 135,957,326 | 2,789,552 | 0 | 0 | 148 | 1,532,598 |

Counts include the flows of duplicate captures (`is_duplicate_capture`), which carry the labels of their originals.

## Columns of the labels block

Every dataset:

| Column | Meaning |
|---|---|
| `canonical_flow_id` | Flow identifier: sha256 of dataset, capture unit and NFStream flow id (joins every block). |
| `dataset` | Dataset name. |
| `publisher_label` | The publisher's label, verbatim, where a publisher record links to the flow; empty otherwise. |
| `publisher_label_canonical` | publisher_label with the dataset's spelling variants unified (within the dataset only). |
| `publisher_label_source` | How the publisher label reached the flow (values per dataset below). |
| `corrected_label` | The evidence-based label (dataset vocabulary); empty when the status is UNRESOLVED. |
| `corrected_label_canonical` | corrected_label with the dataset's spelling variants unified. |
| `label_status` | One of the six statuses below. |
| `label_status_reason` | The evidence or rule behind the status (codes per dataset below). |
| `is_attempted` | True when the evidence shows an attack attempt that did not complete (for example a brute-force connection without a login exchange). |
| `benign_candidate_rule` | For some UNRESOLVED flows: an absence-based rule under which the flow would be benign. This is evidence, not a label; the flow stays UNRESOLVED. |
| `is_duplicate_capture` | True for flows of a capture file that is a byte-identical copy of another capture of the dataset. |
| `duplicate_of_canonical_flow_id` | For those copies: the flow of the original capture whose labels they carry. |

## CIC-IDS2017

Dataset-specific columns:

| Column | Meaning |
|---|---|
| `publisher_labels` | All distinct publisher labels of the linked Zeek connections, joined by \|. |
| `zeek_link_tier` | A: a Zeek connection starts within 1 ms of the flow; B: a Zeek connection starts inside the flow's span (±1 ms). |
| `n_zeek_connections` | Number of linked Zeek connections. |

`publisher_label_source`:

| Value | Flows | Meaning |
|---|---:|---|
| `ZEEK_CONNECTION_PUBLISHER` | 1,992,181 | the publisher label of the linked Zeek connections (all agree) |
| `ZEEK_CONNECTION_PUBLISHER_MULTI` | 31,276 | linked Zeek connections carry different publisher labels: no single publisher label |
| `NONE` | 7,675 | no publisher record links to the flow |

`label_status_reason`:

| Status | Reason | Flows | Meaning |
|---|---|---:|---|
| VERIFIED | `DIRECT_SOURCES_AGREE` | 1,966,589 | The label sources linked to the flow (publisher, DistriNet, LycoS) agree on one class. |
| VERIFIED | `DIRECT_SOURCES_AGREE_MULTIPLE_RECORDS` | 8,638 | As DIRECT_SOURCES_AGREE, over several groups of linked records that carry the same class. |
| VERIFIED | `CLASS_SIGNATURE` | 1,738 | The flow matches a signature of exactly one class: a flow key (one of eight levels, from host pair and port up to service and size profile) that, in this dataset, occurs only in verified flows of that class, at least 3 of them. Each level and class was checked on five half splits of the verified flows (random, by time and by capture, in both directions) and kept only at precision 0.999 for the benign class and 0.99 for attack classes. Matches of several classes are not used. |
| VERIFIED | `DISTRINET_LYCOS_CONSENSUS` | 703 | DistriNet and LycoS agree on the class. |
| VERIFIED | `BOT_COMMAND_CHANNEL` | 420 | A TCP flow on the documented Bot command-and-control channel (205.174.165.73, port 8080) with a host that has verified flows on that channel in the same capture, starting within their time span: the channel's class. |
| VERIFIED | `MULTI_SOURCE_CONSENSUS` | 409 | Several linked sources agree on the class. |
| VERIFIED | `SINGLE_SOURCE_ATTACK_RULE_SUPPORTED` | 398 | One source gives an attack class, and the attack's schedule and host rule supports it. |
| VERIFIED | `RULE_AND_BEHAVIOUR_NO_PUBLISHER_LABEL` | 4 | No publisher label; a rule and the flow's behaviour agree on the class. |
| VERIFIED | `SCHEDULE_ROLE_DDOS` | 2 | The flow runs from the documented attacker to the documented victim on the attack's service inside the attack's documented window (DistriNet replay schedule). |
| CORRECTED | `DISTRINET_LYCOS_OVER_PUBLISHER` | 40,839 | DistriNet and LycoS agree on a class that differs from the publisher's; their class is used. |
| CORRECTED | `CLASS_SIGNATURE` | 3,599 | The flow matches a signature of exactly one class: a flow key (one of eight levels, from host pair and port up to service and size profile) that, in this dataset, occurs only in verified flows of that class, at least 3 of them. Each level and class was checked on five half splits of the verified flows (random, by time and by capture, in both directions) and kept only at precision 0.999 for the benign class and 0.99 for attack classes. Matches of several classes are not used. |
| CORRECTED | `NON_UNICAST_DESTINATION` | 2,036 | No class signature decides; the destination is multicast, broadcast or link-local and no key level carries an attack-class signature: the benign class. No verified attack flow of the dataset has such a destination. |
| CORRECTED | `PACKET_RULE` | 1,213 | A packet-content rule decides the class. |
| CORRECTED | `SCHEDULE_ROLE_DOS_HULK` | 889 | The flow runs from the documented attacker to the documented victim on the attack's service inside the attack's documented window (DistriNet replay schedule). |
| CORRECTED | `SCHEDULE_ROLE_DDOS` | 720 | The flow runs from the documented attacker to the documented victim on the attack's service inside the attack's documented window (DistriNet replay schedule). |
| CORRECTED | `BOT_COMMAND_CHANNEL` | 696 | A TCP flow on the documented Bot command-and-control channel (205.174.165.73, port 8080) with a host that has verified flows on that channel in the same capture, starting within their time span: the channel's class. |
| CORRECTED | `SCHEDULE_ROLE_FTP_PATATOR` | 19 | The flow runs from the documented attacker to the documented victim on the attack's service inside the attack's documented window (DistriNet replay schedule). |
| CORRECTED | `SCHEDULE_ROLE_SSH_PATATOR` | 11 | The flow runs from the documented attacker to the documented victim on the attack's service inside the attack's documented window (DistriNet replay schedule). |
| CORRECTED | `DISTRINET_PRIORITY` | 11 | The sources disagree; DistriNet's class is used. |
| CORRECTED | `SCHEDULE_ROLE_WEB_ATTACK_BRUTE_FORCE` | 9 | The flow runs from the documented attacker to the documented victim on the attack's service inside the attack's documented window (DistriNet replay schedule). |
| CORRECTED | `DISTRINET_CORRECTION_SUPPORTED` | 2 | DistriNet's corrected class is supported by further evidence. |
| CORRECTED | `SCHEDULE_ROLE_DOS_SLOWHTTPTEST` | 2 | The flow runs from the documented attacker to the documented victim on the attack's service inside the attack's documented window (DistriNet replay schedule). |
| CONFLICTING_EVIDENCE | `DIRECT_SOURCES_CONFLICT_RULE_LABEL` | 27 | The linked sources conflict; the corrected label comes from a rule. |
| CONFLICTING_EVIDENCE | `DIRECT_SOURCES_CONFLICT_BEHAVIOUR_LABEL` | 4 | The linked sources conflict; the corrected label comes from the flow's behaviour. |
| QUESTIONABLE | `SINGLE_SOURCE_BENIGN_PACKET_RULES_NEGATIVE` | 1,224 | Only one source labels the flow, as benign; the packet rules find no attack. |
| QUESTIONABLE | `RULE_ONLY_NO_PUBLISHER_LABEL` | 271 | Only a rule supports the class; there is no publisher label. |
| QUESTIONABLE | `SINGLE_SOURCE_BENIGN_LOW_CONFIDENCE` | 36 | Only one source labels the flow, as benign, with low confidence. |
| UNRESOLVED | `NO_DECIDING_EVIDENCE` | 623 | No source or rule decides the class. |

`benign_candidate_rule` (UNRESOLVED flows only; not a label):

| Rule | Flows | Condition |
|---|---:|---|
| `LOCAL_SCOPE` | 2,288 | link-local, multicast, broadcast or unspecified addresses, and no documented attacker |
| `NO_DOCUMENTED_ATTACKER_OUTSIDE_WINDOWS` | 179 | no documented attacker endpoint, outside every attack window |

## CSE-CIC-IDS2018

Dataset-specific columns:

| Column | Meaning |
|---|---|
| `publisher_labels` | All distinct labels of the linked records of the publisher's rerun extractor (CICFlowMeter-V3), joined by \|. |
| `publisher_link_tier` | A: the rerun record starts between 2 s before and 1 s after the flow's start; B: it starts inside the flow's span (±1 s). |
| `n_publisher_records` | Number of linked rerun records. |
| `publisher_record_kinds` | How each linked record got its label: PUBLISHED_ROW (the record's key is in the published files with one label), PUBLISHED_ROW_RULE (the key is published with several labels and the reconstructed rule picks one), RULE (the key is not published; the reconstructed rule). Several kinds are joined by \|. |

`publisher_label_source`:

| Value | Flows | Meaning |
|---|---:|---|
| `PUBLISHER_RULE` | 45,183,513 | at least one linked rerun record is labelled by the reconstructed rule (its row is missing from the published files) |
| `PUBLISHER_ROW` | 10,047,071 | every linked rerun record is in the published files with this label |
| `NONE` | 6,568,919 | no publisher record links to the flow |
| `PUBLISHER_MULTI` | 2,604,675 | linked rerun records disagree: no single publisher label |

`label_status_reason`:

| Status | Reason | Flows | Meaning |
|---|---|---:|---|
| VERIFIED | `CORRECTED_RELEASES:ONE_LABEL` | 31,994,808 | One label from the earlier corrected releases (DistriNet, BCCC) links to the flow. |
| VERIFIED | `CORRECTED_RELEASES:EQUIVALENT_LABELS` | 29,670,337 | The earlier corrected releases give labels that name the same class. |
| VERIFIED | `CORRECTED_RELEASES:IDENTICAL_LABELS` | 169,552 | The earlier corrected releases give identical labels. |
| VERIFIED | `NON_UNICAST_DESTINATION` | 74,500 | No class signature decides; the destination is multicast, broadcast or link-local and no key level carries an attack-class signature: the benign class. No verified attack flow of the dataset has such a destination. |
| VERIFIED | `CLASS_SIGNATURE` | 17,687 | The flow matches a signature of exactly one class: a flow key (one of eight levels, from host pair and port up to service and size profile) that, in this dataset, occurs only in verified flows of that class, at least 3 of them. Each level and class was checked on five half splits of the verified flows (random, by time and by capture, in both directions) and kept only at precision 0.999 for the benign class and 0.99 for attack classes. Matches of several classes are not used. |
| VERIFIED | `SIGNATURE_LEVELS_AGREE_BENIGN` | 328 | No single class signature decides, but at least four of the eight key levels carry a benign signature and none carries an attack-class signature: the benign class. |
| CORRECTED | `CLASS_SIGNATURE` | 560,066 | The flow matches a signature of exactly one class: a flow key (one of eight levels, from host pair and port up to service and size profile) that, in this dataset, occurs only in verified flows of that class, at least 3 of them. Each level and class was checked on five half splits of the verified flows (random, by time and by capture, in both directions) and kept only at precision 0.999 for the benign class and 0.99 for attack classes. Matches of several classes are not used. |
| CORRECTED | `NON_UNICAST_DESTINATION` | 441,766 | No class signature decides; the destination is multicast, broadcast or link-local and no key level carries an attack-class signature: the benign class. No verified attack flow of the dataset has such a destination. |
| CORRECTED | `INFILTRATION_VICTIM_SCAN` | 309,291 | A flow from an infiltration victim (172.31.69.24 on 28-02-2018, 172.31.69.13 on 01-03-2018) to another host of 172.31.0.0/16 during one of its documented infiltration sessions, to a destination service that the victim does not use outside the sessions that day: the victim's internal Nmap scan, labelled with the scan class. The flow starts within 60 s of a session. |
| CORRECTED | `FINAL_CORRECTION_PASS:NO_LABEL` | 248,011 | No earlier corrected release labels the flow; the final correction pass assigns the class (`INFILTRATION_NMAP_PORTSCAN`, `DDOS_LOIC_HTTP`, `DDOS_LOIC_UDP`). |
| CORRECTED | `FTP_PACKET_RULE:ATTACK_ATTACK_CONFLICT` | 193,354 | The earlier corrected releases disagree on the attack class; the FTP packet rule assigns the class (`FTP_BRUTE_FORCE_ATTEMPTED`). |
| CORRECTED | `FINAL_CORRECTION_PASS:ATTACK_ATTACK_CONFLICT` | 142,925 | The earlier corrected releases disagree on the attack class; the final correction pass assigns the class (`BOTNET_GENERIC`, `INFILTRATION_GENERIC`). |
| CORRECTED | `FTP_ATTEMPT_RULE:ATTACK_ATTACK_CONFLICT` | 105,520 | The earlier corrected releases disagree on the attack class; the FTP attempt rule assigns the class (`FTP_BRUTE_FORCE_ATTEMPTED`). |
| CORRECTED | `SIGNATURE_LEVELS_AGREE_BENIGN` | 68,572 | No single class signature decides, but at least four of the eight key levels carry a benign signature and none carries an attack-class signature: the benign class. |
| CORRECTED | `GOLDENEYE_SLOWLORIS_RULE:ATTACK_ATTACK_CONFLICT` | 6,533 | The earlier corrected releases disagree on the attack class; the GoldenEye / Slowloris rule assigns the class (`DOS_GOLDENEYE`, `DOS_SLOWLORIS_ATTEMPTED`). |
| CORRECTED | `NMAP_SCAN_RULE:BENIGN_ATTACK_CONFLICT` | 2,344 | The earlier corrected releases disagree (benign against attack); the Nmap scan rule assigns the class (`INFILTRATION_NMAP_PORTSCAN`). |
| CORRECTED | `ARES_ATTEMPT_RULE:ATTACK_ATTACK_CONFLICT` | 262 | The earlier corrected releases disagree on the attack class; the Ares attempt rule assigns the class (`BOTNET_ARES_ATTEMPTED`). |
| CORRECTED | `SCHEDULE_ROLE_DOS_GOLDENEYE` | 80 | The flow runs from the documented attacker to the documented victim on the attack's service inside the attack's documented window (official attack table). |
| CORRECTED | `WEB_BRUTE_FORCE_ATTEMPT_RULE:ATTACK_ATTACK_CONFLICT` | 68 | The earlier corrected releases disagree on the attack class; the web brute-force attempt rule assigns the class (`WEB_ATTACK_BRUTE_FORCE_ATTEMPTED`, `WEB_ATTACK_BRUTE_FORCE`). |
| CORRECTED | `WEB_BRUTE_FORCE_RULE:ATTACK_ATTACK_CONFLICT` | 60 | The earlier corrected releases disagree on the attack class; the web brute-force rule assigns the class (`WEB_ATTACK_BRUTE_FORCE_ATTEMPTED`). |
| CORRECTED | `DROPBOX_DOWNLOAD_RULE:BENIGN_ATTACK_CONFLICT` | 40 | The earlier corrected releases disagree (benign against attack); the Dropbox download rule assigns the class (`INFILTRATION_DROPBOX_DOWNLOAD`). |
| CORRECTED | `VICTIM_ATTACKER_RULE:BENIGN_ATTACK_CONFLICT` | 5 | The earlier corrected releases disagree (benign against attack); the victim-attacker rule assigns the class (`INFILTRATION_VICTIM_ATTACKER_COMMUNICATION`). |
| CONFLICTING_EVIDENCE | `INFILTRATION_VICTIM_SCAN_OUTSIDE_SCHEDULE` | 9,130 | As INFILTRATION_VICTIM_SCAN, but the flow starts more than 60 s and at most 10 min outside the documented session: the scan class, with a status that records that the schedule does not confirm it. |
| UNRESOLVED | `CORRECTED_RELEASES:NO_LABEL` | 386,327 | No earlier corrected release labels the flow, and no rule decides it. |
| UNRESOLVED | `SMB_SCAN_UNDOCUMENTED_SOURCE` | 2,487 | A flow from a host outside 172.31.0.0/16 to port 445 of a testbed host. The official attack table does not list the source as an attacker, and no earlier corrected release labels the flow. Scanning outside the documented attacks: neither the benign class nor an attack class of the dataset applies, so no class is assigned. |
| UNRESOLVED | `CORRECTED_RELEASES:BENIGN_ATTACK_CONFLICT` | 73 | The earlier corrected releases disagree (benign against attack), and no rule decides. |
| UNRESOLVED | `CORRECTED_RELEASES:ATTACK_ATTACK_CONFLICT` | 27 | The earlier corrected releases disagree on the attack class, and no rule decides. |
| UNRESOLVED | `NO_LINKED_EVIDENCE` | 25 | No label evidence could be linked to the flow. |

`benign_candidate_rule` (UNRESOLVED flows only; not a label):

| Rule | Flows | Condition |
|---|---:|---|
| `NO_DOCUMENTED_HOST_EXCEPT_SMB` | 996,188 | no documented attacker or victim endpoint, excluding TCP ports 135, 139 and 445 |
| `LOCAL_SCOPE` | 361,888 | link-local, multicast, broadcast or unspecified addresses, and no documented attacker |

## CIC-DDoS2019

Dataset-specific columns:

| Column | Meaning |
|---|---|
| `capture_day_group` | Capture day of the flow (01-12 or 03-11). |

`publisher_label_source`:

| Value | Flows | Meaning |
|---|---:|---|
| `DIRECT_ROW` | 70,190,782 | a specific publisher record links to the flow |
| `EQUIVALENCE_CONSENSUS` | 555,271 | publisher records that cannot be told apart link to the flow and agree |
| `NONE` | 8,662 | no publisher record links to the flow |

`label_status_reason`:

| Status | Reason | Flows | Meaning |
|---|---|---:|---|
| VERIFIED | `PUBLISHER_RECORD` | 64,104,834 | A specific publisher record links to the flow; its label is kept. |
| VERIFIED | `PAYLOAD_DNS_STRUCTURE` | 5,016,623 | The payload has DNS structure, which supports the publisher's DNS label. |
| VERIFIED | `PUBLISHER_EQUIVALENT_RECORDS_AGREE` | 555,271 | Publisher records that cannot be told apart link to the flow and carry the same label. |
| VERIFIED | `DNS_FRAGMENT_ADJACENT` | 34,027 | A UDP fragment without payload from 172.16.0.5 to 192.168.50.1 whose nearest verified flow on the same host pair, within 5 ms, is DrDoS_DNS and no other class: DrDoS_DNS. |
| CORRECTED | `PAYLOAD_NBNS_AT_VICTIM` | 231,128 | Every payload record that covers the flow shows one protocol signature, NBNS, at the victim endpoint: NetBIOS. |
| CORRECTED | `PORTMAP_AFTER_WINDOW_TO_NETBIOS` | 185,639 | Publisher PortMap label after the documented PortMap window: reassigned to the adjacent NetBIOS attack. |
| CORRECTED | `UDPLAG_SYN_PROFILE_TO_SYN` | 181,776 | Publisher UDP-lag label on a TCP SYN flow inside the SYN window: reassigned to SYN. |
| CORRECTED | `TFTP_BOUNDARY_TO_SYN` | 151,509 | Publisher TFTP label before the documented TFTP window: reassigned to the adjacent SYN attack. |
| CORRECTED | `SYN_ONLY_IN_SYN_WINDOW` | 150,659 | A TCP flow whose source sends only SYN packets (no ACK, FIN or RST), with a victim endpoint, starting inside the documented SYN window of the day: Syn. Of the verified and corrected flows this test selects, at least 99.9 % already carry Syn. |
| CORRECTED | `PREVIOUS_ATTACK_CARRYOVER` | 133,860 | A UDP flow at a victim whose payload class is not expected for its label but equals the class of the attack documented just before, starting between that attack's window and the end of the label's window (60 s margin): reflector replies of the previous attack that arrived after the schedule moved on. The payload class. |
| CORRECTED | `CLASS_SIGNATURE` | 1,713 | The flow matches a signature of exactly one class: a flow key (one of eight levels, from host pair and port up to service and size profile) that, in this dataset, occurs only in verified flows of that class, at least 3 of them. Each level and class was checked on five half splits of the verified flows (random, by time and by capture, in both directions) and kept only at precision 0.999 for the benign class and 0.99 for attack classes. Matches of several classes are not used. |
| CORRECTED | `PAYLOAD_NTP_STRUCTURE` | 319 | Publisher DNS label; every payload record that covers the flow has NTP structure: NTP. |
| CORRECTED | `PAYLOAD_LDAP_AT_VICTIM` | 66 | Every payload record that covers the flow shows one protocol signature, LDAP, at the victim endpoint: LDAP. |
| AMBIGUOUS | `SNMP_BEFORE_WINDOW:EVIDENCE_MIXED` | 384 | Publisher SNMP label before the documented SNMP window; the evidence is mixed, so the label is not corrected. |
| AMBIGUOUS | `UDPLAG_DURING_WEBDDOS_WINDOW:EVIDENCE_MATCHES_NEITHER` | 261 | Publisher UDP-lag label inside the WebDDoS window; the traffic matches neither class. |
| CONFLICTING_EVIDENCE | `SPLIT_CONNECTION_OUTSIDE_SCHEDULE` | 325 | The flow is one of several TCP connections that an earlier, unsplit extraction merged into one attack-labelled flow. It starts more than 60 s outside every documented window of that class, so the schedule cannot confirm the inherited label (label kept). |
| CONFLICTING_EVIDENCE | `TCP_PROFILE_VS_UDP_LABEL` | 8 | A TCP flow carries a UDP attack label (UDP-lag). |
| UNRESOLVED | `NO_PUBLISHER_RECORD` | 4,883 | No publisher record links to the flow. |
| UNRESOLVED | `PAYLOAD_NTP_STRUCTURE_UNCONFIRMED` | 1,092 | Publisher DNS label; the payload is not DNS but NTP-like, and no rule confirms another class. |
| UNRESOLVED | `REASSIGNMENT_WITHDRAWN_NO_PAYLOAD_EVIDENCE` | 338 | Publisher DNS label; an earlier reassignment to LDAP was withdrawn because the payload does not support it, and no class is assigned. |

`benign_candidate_rule` (UNRESOLVED flows only; not a label):

| Rule | Flows | Condition |
|---|---:|---|
| `DOCUMENTED_PC_TO_PUBLIC_ADDRESS` | 1,298 | a documented testbed PC talking to a public address |
| `OUTSIDE_WINDOWS_NO_VICTIM` | 188 | outside every attack window, and no victim endpoint |

## UNSW-NB15

Dataset-specific columns:

| Column | Meaning |
|---|---|
| `publisher_link_class` | Link between the flow and the publisher's records (values below). |
| `publisher_link_tiers` | Link tiers used: A start-aligned (±1 s), B in-span. |
| `n_publisher_records` | Number of linked publisher records. |
| `n_exclusive_publisher_records` | Linked publisher records that link to this flow only. |
| `publisher_record_labels` | Labels of the linked publisher records, as published. |
| `publisher_record_ids` | Identifiers of the linked publisher records. |
| `ground_truth_categories` | Categories of the linked events of the publisher's ground-truth event list. |
| `n_ground_truth_events` | Number of linked ground-truth events. |
| `ground_truth_agreement` | AGREE: the ground-truth category agrees with the record label; GT_ONLY: only ground-truth events link. |

`publisher_label_source`:

| Value | Flows | Meaning |
|---|---:|---|
| `PUBLISHER_RECORD_LINK` | 1,933,208 | one publisher record links to the flow |
| `MULTI_RECORD_CONSENSUS` | 75,624 | several publisher records link to the flow and agree |
| `NONE` | 50,847 | no publisher record links to the flow |

`publisher_link_class`:

| Value | Flows | Meaning |
|---|---:|---|
| `ONE_TO_ONE` | 1,933,208 | one record, linked to this flow only |
| `MULTIPLE_RECORDS_AGREE` | 75,624 | several records that agree |
| `NO_RECORD` | 48,294 | no record links to the flow |
| `MULTIPLE_RECORDS_DISAGREE` | 1,395 | several records that disagree |
| `RECORD_SHARED_ACROSS_FLOWS` | 1,158 | the record also links to other flows |

`label_status_reason`:

| Status | Reason | Flows | Meaning |
|---|---|---:|---|
| VERIFIED | `PUBLISHER_RECORD_ONE_TO_ONE` | 1,871,233 | Exactly one publisher record links to the flow, and to no other flow. |
| VERIFIED | `PUBLISHER_RECORDS_AGREE` | 71,586 | Several publisher records link to the flow and agree. |
| VERIFIED | `PUBLISHER_RECORD_ONE_TO_ONE;GROUND_TRUTH_AGREES` | 61,975 | As PUBLISHER_RECORD_ONE_TO_ONE, and the publisher's ground-truth event list agrees. |
| VERIFIED | `PUBLISHER_RECORDS_AGREE;GROUND_TRUTH_AGREES` | 4,038 | As PUBLISHER_RECORDS_AGREE, and the ground-truth event list agrees. |
| CORRECTED | `SERVER1_NORMAL_HOST_PAIR` | 43,135 | No publisher record; the flow runs between the documented normal-traffic clients (59.166.0.0-9) and servers (149.171.126.0-19), a host pair whose linked flows are all normal. |
| CORRECTED | `CLASS_SIGNATURE` | 479 | The flow matches a signature of exactly one class: a flow key (one of eight levels, from host pair and port up to service and size profile) that, in this dataset, occurs only in verified flows of that class, at least 3 of them. Each level and class was checked on five half splits of the verified flows (random, by time and by capture, in both directions) and kept only at precision 0.999 for the benign class and 0.99 for attack classes. Matches of several classes are not used. |
| CORRECTED | `GROUND_TRUTH_EVENT` | 28 | The record link is ambiguous; the linked ground-truth events carry exactly one category. |
| AMBIGUOUS | `RECORD_SHARED_ACROSS_FLOWS` | 763 | The linked publisher record also links to other flows. |
| CONFLICTING_EVIDENCE | `PUBLISHER_RECORDS_DISAGREE` | 1,395 | Several linked publisher records disagree. |
| UNRESOLVED | `NO_PUBLISHER_RECORD` | 5,047 | No publisher record links to the flow. |

`benign_candidate_rule` (UNRESOLVED flows only; not a label):

| Rule | Flows | Condition |
|---|---:|---|
| `NO_ATTACKER_HOST` | 255 | no endpoint in the attack-client range 175.45.176.0-3 |

## CIC-IoT2023

Dataset-specific columns:

| Column | Meaning |
|---|---|
| `capture_class` | The capture file's class (the publisher labels every flow of a capture with it). |
| `device_signature` | The attack signature the flow matches (TCP, UDP, SCAN, RELAY, GRE, ICMP_FLOOD, ICMP_SWEEP, BRUTE, WEB). |
| `device_signature_hits` | All signatures the flow matches, joined by \|. |

`publisher_label_source`:

| Value | Flows | Meaning |
|---|---:|---|
| `CAPTURE_FILE` | 140,279,624 | the label of the capture file |

`label_status_reason`:

| Status | Reason | Flows | Meaning |
|---|---|---:|---|
| VERIFIED | `DEVICE_SIGNATURE_TCP` | 132,056,041 | A flow of a documented attacking device, in an attack capture, that matches the capture's attack signature (TCP). |
| VERIFIED | `DEVICE_SIGNATURE_UDP` | 2,217,562 | A flow of a documented attacking device, in an attack capture, that matches the capture's attack signature (UDP). |
| VERIFIED | `DEVICE_SIGNATURE_SCAN` | 710,428 | A flow of a documented attacking device, in an attack capture, that matches the capture's attack signature (SCAN). |
| VERIFIED | `ATTACKER_REPLY_ANY_SOURCE_PORT` | 329,925 | As ATTACKER_REPLY for a flow with no exact reversed match: the attacking device's flows go to this flow's source address and port with the same protocol, from any source port (attacks that use a new source port per flow). |
| VERIFIED | `ATTACKER_REPLY` | 308,019 | A flow from a device to a documented attacking device, in an attack capture (not a spoofing capture), on the exact reversed address-and-port pair of that device's verified attack flows, which carry one class, starting within 120 s of their span: that class. A reply carries the class of the attack it answers, as the publisher labels it. |
| VERIFIED | `PUBLISHER_BENIGN_CAPTURE` | 301,747 | A flow of a benign capture; the publisher's benign label is kept. |
| VERIFIED | `DEVICE_SIGNATURE_RELAY` | 17,907 | A flow of a documented attacking device, in an attack capture, that matches the capture's attack signature (RELAY). |
| VERIFIED | `CLASS_SIGNATURE` | 11,479 | The flow matches a signature of exactly one class: a flow key (one of eight levels, from host pair and port up to service and size profile) that, in this dataset, occurs only in verified flows of that class, at least 3 of them. Each level and class was checked on five half splits of the verified flows (random, by time and by capture, in both directions) and kept only at precision 0.999 for the benign class and 0.99 for attack classes. Matches of several classes are not used. |
| VERIFIED | `DEVICE_SIGNATURE_GRE` | 1,214 | A flow of a documented attacking device, in an attack capture, that matches the capture's attack signature (GRE). |
| VERIFIED | `DEVICE_SIGNATURE_ICMP_FLOOD` | 1,120 | A flow of a documented attacking device, in an attack capture, that matches the capture's attack signature (ICMP_FLOOD). |
| VERIFIED | `DEVICE_SIGNATURE_BRUTE` | 1,108 | A flow of a documented attacking device, in an attack capture, that matches the capture's attack signature (BRUTE). |
| VERIFIED | `DEVICE_SIGNATURE_WEB` | 696 | A flow of a documented attacking device, in an attack capture, that matches the capture's attack signature (WEB). |
| VERIFIED | `DEVICE_SIGNATURE_ICMP_SWEEP` | 80 | A flow of a documented attacking device, in an attack capture, that matches the capture's attack signature (ICMP_SWEEP). |
| CORRECTED | `CLASS_SIGNATURE` | 1,944,264 | The flow matches a signature of exactly one class: a flow key (one of eight levels, from host pair and port up to service and size profile) that, in this dataset, occurs only in verified flows of that class, at least 3 of them. Each level and class was checked on five half splits of the verified flows (random, by time and by capture, in both directions) and kept only at precision 0.999 for the benign class and 0.99 for attack classes. Matches of several classes are not used. |
| CORRECTED | `BENIGN_DEVICE_BASELINE` | 845,288 | A flow of an attack capture (not a spoofing capture) with no attacking device or victim Raspberry Pi as an endpoint and no class signature. Its device key (MAC pair, protocol, service port) occurs in the verified flows of the benign captures, and its source device sends at most twice its highest per-minute flow count in the benign captures: the benign class. |
| QUESTIONABLE | `BENIGN_CAPTURE_SIGNATURE_MATCH` | 148 | A flow of a benign capture that matches an attack signature; it keeps the benign label with reduced confidence. |
| UNRESOLVED | `NO_DEVICE_SIGNATURE_IN_ATTACK_CAPTURE` | 1,532,598 | A flow of an attack capture that does not match the capture's attack signature from an attacking device. |

`benign_candidate_rule` (UNRESOLVED flows only; not a label):

| Rule | Flows | Condition |
|---|---:|---|
| `NO_ATTACKING_DEVICE` | 3,974,068 | no endpoint is a documented attacking device |

## Splits block

| Column | Meaning |
|---|---|
| `duplicate_group_id` | Flows with identical standardised features (35 columns of `common_flow`) share a group. |
| `duplicate_group_size` | Number of flows in the group. |
| `fold_strat` | Stratified group 5-fold (0-4): whole duplicate groups per fold, class-stratified. |
| `split_strat` | 70/15/15 hold-out (train / val / test), whole duplicate groups, class-stratified. |
| `split_time` | Time-blocked split (train / val / test) of whole capture units in time order. |
| `split_unit_rank` | Rank of the flow's capture unit in time order (the basis of `split_time`). |

Flows of duplicate captures share the duplicate group of their originals. They should be excluded from training and evaluation.
