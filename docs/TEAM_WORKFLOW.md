# Team workflow

Leader: Arpit Raj Gupta. Co-Leader: Raunit Singh. Team members: Bittu Kumar and Deepak Noniya.

Technical module ownership and backups are not yet assigned. Suggested branches:

| Branch | Area |
|---|---|
| feature/static-lockfile | Static analysis and cryptographic approval |
| feature/sandbox | Restricted runtime and monitoring |
| feature/software | FastAPI, React, integration and reports |
| feature/classifier | Data and classifier evaluation |

Each member works on the branch for their assigned module. Pull latest main before starting. Use a pull request for integration, require a teammate's review as a team procedure, and record tests and unmet requirements honestly. Main is the integration branch. Branch protection settings must be configured separately if available.

```sh
git fetch origin
git switch feature/software
# Make changes and test locally.
git add <reviewed-files>
git commit -m "Describe your module change"
git push -u origin feature/software
```

Do not force-push main. Never upload real credentials, private keys, restricted datasets or live malicious skills. Dataset access, guide approval and module owners remain team decisions.
