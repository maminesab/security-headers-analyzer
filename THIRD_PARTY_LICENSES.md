# Licenses of third-party packages

This repository contains no third-party code. `pip` downloads the packages below, at the versions in
`requirements.lock`. The information comes from the metadata of each package, read on 2026-12-31. It
is an overview, not legal advice.

| Package | License | Needed for |
|---|---|---|
| annotated-doc, annotated-types, anyio, h11, markdown-it-py, mdurl, pydantic, pydantic-core, PyYAML, rich, typer, typing-inspection | MIT | Scanner |
| colorama, httpcore, httpx, idna, Jinja2, MarkupSafe | BSD | Scanner |
| Pygments | BSD-2-Clause | Scanner |
| shellingham | ISC | Scanner |
| typing-extensions | PSF-2.0 | Scanner |
| tzdata | Apache-2.0 | Scanner (Windows) |
| certifi | MPL-2.0 | Scanner |
| psycopg, psycopg-binary, psycopg-pool | LGPL-3.0-only | Web application only (extra `server`) |
| waitress | ZPL-2.1 | Web application only (extra `server`) |

**Compatibility with Apache-2.0:** MIT, BSD, ISC, PSF, ZPL and Apache-2.0 are permissive. MPL-2.0 applies
to the files of certifi, which are used unchanged. The LGPL allows use as a separate, replaceable
library, which is how psycopg is used here.

**If you pass on a container image** that you built from the `Dockerfile`, you also pass on these
packages, Python and Alpine Linux. You then have to meet their terms, including those of the LGPL and of
the GPL-licensed parts of Alpine. This project publishes source code and Python packages, no images.

The code of conduct is the Contributor Covenant 2.1, licensed under CC BY 4.0.

Development tools (pytest, Hypothesis, ruff, mypy and others) are not distributed with the project.
