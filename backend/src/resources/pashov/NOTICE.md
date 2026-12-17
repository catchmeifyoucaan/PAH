# Pashov skill bundle

These resources are vendored from [`pashov/skills`](https://github.com/pashov/skills) at commit
`0e3ab7236a2ec2335156d329635d9964e33d2c41` and are distributed under the included MIT license.

| Pack             | Pinned upstream version |
| ---------------- | ----------------------- |
| Solidity Auditor | 4.3                     |
| X-Ray            | 2.3                     |
| Fizz             | 1.5                     |

`manifest.json` is the version source used by the backend resource loader. When refreshing a pack,
update the vendored pack directories, pinned source revision, versions in the manifest, and this notice
together. The backend stores the skill adapter and upstream companion files as a managed resource;
the executor verifies each companion file checksum before materializing it into a scan workspace.
