# Publishing the documentation

The [Pages workflow](https://github.com/nikita-petko/lindivert/blob/master/.github/workflows/docs.yml)
builds the MkDocs site with strict link checking and deploys its `site/`
artifact using GitHub Pages.

## One-time setup

In the Lindivert GitHub repository, open **Settings → Pages** and set the
build and deployment source to **GitHub Actions**. The workflow needs the
repository's Pages feature enabled and the default `GITHUB_TOKEN` permissions
for `pages: write` and `id-token: write` during deployment; those permissions
are scoped to its deploy job.

## Deploy

The workflow runs when documentation files, `mkdocs.yml`, or
`requirements-docs.txt` change on `master`. It can also be started manually
from the **Actions** tab using **Deploy MkDocs to GitHub Pages**. The build
job installs the pinned-range documentation dependencies and runs:

```sh
python -m mkdocs build --strict
```

Only a successful build is uploaded and deployed. The deployment job publishes
the `site/` directory and reports the resulting page URL in the workflow run.

To preview changes without publishing, run `python -m mkdocs serve` locally;
see [build this documentation](index.md#build-this-documentation).
