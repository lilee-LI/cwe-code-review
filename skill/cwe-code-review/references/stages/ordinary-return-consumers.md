# Follow an ordinary return value across files

Use this source lookup when a change affects a returned value and the current business-review packet does not show what callers do with it. The comparison needs two fixed commits in the same Git repository.

```sh
python scripts/ordinary_return_consumers.py --repo <REPO> --base <BASE_SHA> --head <HEAD_SHA> --out <WORK>/return_consumers --max-bytes 9000
```

Read `index.json` before sending `source.txt`. The tool looks for changed function bodies with a value-return statement, then finds spelling matches in other production C, C++ and Java files. It favors conditional calls and assignments followed by a branch or return. A plain declaration, a name in a table, a discarded result or a qualified name match provides insufficient evidence on its own. The index records these distinctions, exact Git blobs, the packet digest, omitted source and limits. Only numbered lines in the packet are evidence delivered to the reader.

Trace the branch with a concrete argument and a contrasting case. Check where the returned value is written, the actual callee, its conditional compilation or overload, and the effect in the caller. Nearby code may be unrelated to the branch. A reproduced return value is not sufficient to prove a downstream outcome.

When the immediate caller changes a public output, a state transition or the operation it chooses, assess that specific contract on the same input in both versions. Record a more distant timing or availability consequence separately. If the contract is unspecified, identify the missing evidence. An unproved timing claim does not by itself settle whether the visibly different output violates its own contract.

Use the same source budget as the existing review and record which original diff evidence remains available. Source outside the existing projection must be verified against the same upstream head and recorded as an input change. A bounded scan may miss macro-generated return paths, indirect calls, overloads or consumers in omitted files. Report these gaps when they could affect the conclusion. A zero-result lookup cannot establish that a return value is unused.
