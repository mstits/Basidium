C-oracle report captures for the Rust `src/report.rs` byte-parity unit tests.

Files:
  scenario.json / scenario.csv
      from:  ./basidium --dry-run -M arp -n 2048 --scenario examples/ci-smoke.tco \
                 --seed 1 --report scenario.json --csv scenario.csv
  sweep.json / sweep.csv
      from:  ./basidium --dry-run -M arp --sweep 1000:2000:1000:1 --seed 42 \
                 --report sweep.json --csv sweep.csv

The unit tests in src/report.rs reconstruct the equivalent ReportData
snapshot and compare against these bytes after masking the same volatile
fields the golden harness masks (generated, peak_pps, pps_achieved,
total_packets, root duration_s).  Regenerate by re-running the commands
above from the repo root with the C binary present; any intentional change
to the report format must land here in the same commit.
