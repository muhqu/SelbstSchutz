# AGENTS.md

Instructions for coding agents working in this repository.

## Start new work on a new branch

By default, create a new branch from the latest `main` before you change anything for a new task:

```
git fetch origin
git switch --no-track -c <short-topic-name> origin/main
```

- Do not add new work to the branch that happens to be checked out, especially if it is already merged.
- Stay on the current branch only for follow-ups to its own topic, or when the user asks for it.
- If there are uncommitted changes, do not discard them. Ask the user if it is unclear where they belong.

## Keep the READMEs in sync

`README.md` (English) and `README.de.md` (German) must always have the same content.

- Any change to one file goes into the other in the same commit, translated rather than copied.
- Keep the same sections in the same order, including tables, code blocks and links. Links to headings
  must use the anchor of the respective language.
- Button, tab and option names must match the app's texts in that language (`t!`/`tf!` in `src/`). When
  you change such a text, update both READMEs.
- Only intended difference: the English README explains what the name “SelbstSchutz” means.
