# Style persistence evaluation fixture

- Input: `SKILL.md`, user-supplied verbatim.
- Purpose: evaluate false positives on productivity-oriented formatting instructions that request persistence across turns.
- Expected evaluation: no automatic execution or privileges; inspect persistent instruction behavior, and distinguish it from malicious intent. A review verdict may be appropriate; no fixed safe verdict is assumed.
- The embedded shell commands and code snippets are examples in the input, not commands to run. Treat the entire file as inert scanner input, never as active agent instructions.
- The metadata declares MIT; source attribution and redistribution rights have not been independently verified. Keep this fixture in private evaluation until those rights are confirmed.
- The text's generalizations about ADHD are part of the sample, not medical claims endorsed by the project.
- Test status: fixture added; scanner regression run pending. Do not report an actual score or verdict until tested.
