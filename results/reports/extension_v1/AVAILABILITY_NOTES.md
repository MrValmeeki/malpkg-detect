# Availability evidence and exploratory-file status

Use `datadog_verified_blob_history.csv`: every original archive's bytes match its
frozen source Git blob, and the first addition of that identical blob is traced
across earlier names. `datadog_blob_label_history.csv` is the intermediate mapping;
the verified file adds actual local-byte/source-blob checks.

Do not use `datadog_label_history.csv` as first availability. It is an exploratory
current-path-only mapping; category-directory moves in 2025 make many dates too
late. It is preserved to explain the corrected method, not silently overwritten.

Git committer times and public repository history are evidence proxies, not
independent server publication receipts or proof of analyst decision times. First
file creation also does not establish the time a current campaign assignment was
added; historical_availability/campaign_assignment_history.csv checks the assignment
and exact version within prior file contents.

The GitHub recursive tree responses DataDog_tree.json, DataDog_frozen_tree.json and
npm_tree.json are truncated exploratory responses. They are not complete sample
populations. npm acquisition uses the complete `git ls-tree -r` names recorded in
npm_git_tree_names.txt at the frozen source revision. The abandoned size-query
npm_git_tree.txt is partial and unused; requesting blob sizes caused lazy object
fetches, so the read was interrupted and replaced by tree names alone. Existing
raw source files were never rewritten.

Initial npm preprocessing and metadata split preparation have explicit SUPERSEDED
and FAILED notes. Authoritative final paths are preprocessing_v2 and
experiment_inputs_v2. Both amendments happened before new classifier fitting.
