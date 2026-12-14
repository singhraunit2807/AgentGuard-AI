# Phase 25 — Windows desktop pilot

- Existing Windows portable build: SHA-256 `fdc4219e8b411dc83769b60f16cbb8cba2716a6ccc05b85c3a8a0e5febb0da17`.
- Source SHA-256: `622ecc7499674ccaa11ecde24d01284fd5998974b8a4cbd78b9131bdd4cd6c0a`.
- Verified by same-PC freshly extracted executable self-test, including bundled baseline model hashes and real fixed managed study worker.
- Folder discovery, offline static/ML scanning and optional periodic integrity rescans are supported. No automatic skill execution.
- Runtime decisions cover only the explicitly managed worker and its broker requests; arbitrary third-party agent runtime monitoring and OS-wide enforcement are not implemented.
- Independent clean Windows PC testing and public redistribution clearance remain open.
- Training data: https://huggingface.co/datasets/ProtectSkills/MaliciousSkillBench (revision d4b42ce5766a6e0359c987cf59c1007cb3795a90). Benchmark code license alone does not clear the model or all source artifacts. Review project/team authorization, model/data provenance and frozen dependency notices before publishing.
- Public download intentionally withheld. Existing hosted scanner and GitHub scanner unchanged. No portable binary, dataset, model weights or local environment uploaded by this sync.

## Closeout evidence and release gates

- User-reported closeout: archive checksum and project-scoped host-event adapter fixture tests passed. Windows Sandbox unavailable; Claude CLI not detected. No independent clean-PC or live third-party host test has passed yet.
- License evidence: [benchmark code](https://github.com/protectskills/MaliciousSkillBench) Apache-2.0; [current dataset card](https://huggingface.co/datasets/ProtectSkills/MaliciousSkillBench) CC BY 4.0 with third-party artifact terms retained. Exact training revision license could not be reverified. This is preliminary evidence, not legal clearance. Confirm training-source rights, model provenance, team approval, and frozen dependency notices before distribution.
- Release gate: test the verified ZIP on an independent Windows PC without Python installed, then test real host events with an explicitly supported host. Publish only after permission review. No binary or weights uploaded here.
- The review-branch web page includes an accurate internal-pilot status, not a download link. Production deployment is unchanged.
