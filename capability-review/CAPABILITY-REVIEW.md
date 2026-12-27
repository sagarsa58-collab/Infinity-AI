# Infinity-AI capability review (isolated, no production dependency changes)

## Security release gate
Review OSV-Scanner v2.8.1 and Gitleaks v8.30.0 findings before a release. Advisory matches are not proof of exploitability. Gitleaks flags potential secrets; do not print, upload, test against live services, or commit secret values. Classify current tree versus history. Private remediation and credential rotation require owner's authority where applicable. MobSF's pinned v4.7.1 historical APK analysis is not the final build's clearance. Repeat static and dynamic reviews on the final owner-signed APK; include native and Gradle dependencies.

## Candidate acceptance criteria

| Candidate | Exact reviewed release | Initial experiment | Required before integrating |
|---|---|---|---|
| SQLCipher Android | net.zetetic:sqlcipher-android:4.22.0 (source tag v4.22.0, 3645fc3dd799365fffa611a16132887f479a0631) | Verify Maven artifact identity, repository checksum and AAR-native ELF segment alignment | Preserve existing WatermelonDB chats; design a separate encrypted memory database and Android Keystore-wrapped random database key; no plaintext fallback. Test wrong-key rejection, process death, migration/recovery, locked device, WAL/SHM and backup leakage, both supported ABIs, final APK alignment. |
| LiteRT-LM | com.google.ai.edge.litertlm:litertlm-android:0.21.0 (source tag v0.21.0, a38b9962f8f24a65b23d2d870770e43d7da2c8f6) | Read-only AAR inspection | Add optional inference adapter, keep llama.rn default until actual phone benchmark. Confirm Kotlin/Gradle and ABI compatibility, selected model format/quality, offline CPU/GPU capability, memory and thermal behavior. Review transitive dependencies and licences. |
| sqlite-vec | 0.1.9 (source tag v0.1.9, e9f598abfa0c06b328d8fe5da9c3760cce74be10) | Hash-verified Linux wheel with synthetic in-memory nearest-neighbour and deletion experiment | Pre-v1 API changes possible; build static extension compatible with the chosen encrypted SQLite backend, not a second plaintext database. Disable arbitrary extension loading. Test delete, dimension/model version changes, user-controlled memory access, backups, crash behavior and 16 KiB device. No personal data in tests. |
| LM Evaluation Harness | 0.4.13 (source tag v0.4.13, ddd67220430a2470529f25fd5c05a576ca1057a0) | Hash-verified wheel, inspect entry point and local model adapter; no dependency installation | Prepare reviewed, hashed Python environment and cached licensed datasets on owner-hosted computer. Benchmark real local model, no external API keys. Record model SHA, quantisation, runtime, hardware, seed, prompt template, evaluation dataset revision, accuracy, time-to-first-token, tokens/sec, peak memory, and thermal/power constraints. |

Initial benchmarks on a future local server: GSM8K for arithmetic/reasoning, MMLU for knowledge, HellaSwag for commonsense continuation. Use comparable settings and fixed subsets for smoke tests, then full tests. Test permission boundaries, factual calibration and local-memory integrity separately; public benchmark scores alone are insufficient.

Example after a reviewed install and pre-cached datasets, with an owner-operated server bound only to loopback:

```sh
HF_HUB_OFFLINE=1 HF_DATASETS_OFFLINE=1 HF_HUB_DISABLE_TELEMETRY=1 \
  lm-eval run --model local-completions --tasks gsm8k --limit 20 \
  --model_args 'model=LOCAL_MODEL,base_url=http://127.0.0.1:8000/v1/completions,num_concurrent=1,tokenized_requests=False' \
  --output_path ./private-evaluation-results
```

This is a smoke-test recipe, not a measured intelligence score. Verify CLI from exact release and hold out evaluation questions from development. Enforce network isolation at OS/container level rather than relying only on environment variables. No public upload of prompts or memory; no server exposure without approval.

Sources: https://github.com/sqlcipher/sqlcipher-android ; https://developers.google.com/edge/litert/overview ; https://github.com/asg017/sqlite-vec ; https://github.com/EleutherAI/lm-evaluation-harness ; https://pypi.org/project/sqlite-vec/0.1.9/ ; https://pypi.org/project/lm-eval/0.4.13/.
