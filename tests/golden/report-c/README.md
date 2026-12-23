C-oracle report captures for the Rust `src/report.rs` byte-parity unit tests.

Files:
  scenario.json / scenario.csv
      from:  ./basidium --dry-run -M arp -n 2048 --scenario examples/ci-smoke.tco \
                 --seed 1 --report scenario.json --csv scenario.csv
  sweep.json / sweep.csv
      from:  ./basidium --dry-run -M arp --sweep 1000:2000:1000:1 --seed 42 \
                 --report sweep.json --csv sweep.csv

  sweep-nccl-deg.json / sweep-nccl-deg.csv
      from:  ./basidium --dry-run -M mac --sweep 1000:3000:1000:1 --seed 1 \
                 --nccl-binary <stub-drop> --stop-on-degradation 30 \
                 --report ... --csv ...   (exit 2, halted_early)
  sweep-nccl-flat.json / sweep-nccl-flat.csv
      from:  ./basidium --dry-run -M mac --sweep 1000:2000:1000:1 --seed 1 \
                 --nccl-binary <stub-flat> --stop-on-degradation 30 (exit 0)
  sweep-nccl-inf.json / sweep-nccl-inf.csv
      from:  ./basidium --dry-run -M mac --sweep 1000:2000:1000:1 --seed 1 \
                 --nccl-binary <stub-inf>  (inf/nan rows dropped, exit 0)
  scenario-nccl-deg.json / scenario-nccl-deg.csv
      from:  ./basidium --dry-run --scenario deg.tco --seed 1 \
                 --nccl-binary <stub-drop> --stop-on-degradation 30 (exit 2)

  where <stub-drop> prints busbw 100.0 on the first call then 10.0 (a
  90% drop), <stub-flat> prints constant 100.0, and <stub-inf> prints
  inf/nan rows (mirrors tests/run-all.sh sections 23-24).

The unit tests in src/report.rs reconstruct the equivalent ReportData
snapshot and compare against these bytes after masking the same volatile
fields the golden harness masks (generated, peak_pps, pps_achieved,
total_packets, root duration_s).  Regenerate by re-running the commands
above from the repo root with the C binary present; any intentional change
to the report format must land here in the same commit.
