---
name: log-search
description: Use to log-search in this repo.
---

Recent commits:

!`git log --oneline -20`

Status columns: !`git status --short | awk '{print \$2}'`

Find the commits that mention $ARGUMENTS.
