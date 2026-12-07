# Mopsus casebook

[Live site](https://mopsus.org/) · [Architecture and attribution](https://mopsus.org/#about) · [Impact map](https://mopsus.org/impact/)

Static HTML hosted on Cloudflare Workers Static Assets. The English and Korean interfaces share the same incident IDs. The main impact visualization reproduces the supplied specimen dataset. The separate [/impact/archive/](https://mopsus.org/impact/archive/) visualization is a snapshot linked to the case reports.

## Rebuild

Use Node 22 or later. `sources.lock.json` pins the [incident database](https://github.com/ye11oc4t/mopsus) and [rule catalog](https://github.com/ye11oc4t/mopsus-rules) to immutable Git revisions.

```sh
node scripts/sync-catalog.mjs
node scripts/generate-case-pages.mjs
node scripts/validate-case-pages.mjs
node scripts/build-dist.mjs
python -m http.server 4174 --directory dist
```

Open http://localhost:4174. Refresh the pins and commit the regenerated files together. CI checks the embedded data and case pages. Deployment uses the included Wrangler configuration.

The first database release imports the existing casebook. Independent source and quote review is pending. Code is licensed under Apache-2.0; original database curation is [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Third-party material retains its original attribution.
