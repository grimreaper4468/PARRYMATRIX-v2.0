# Vendored browser libraries

Inlined into `map/dist/map.html` by `build.py`, so the viewer runs offline and on air-gapped customer networks.
Files are the npm releases as published (line endings normalised to LF). To update one: `npm pack <pkg>@<version>`,
copy the file here, update this table, run `python build.py`.

| File | Package | Licence | SHA-256 (LF) |
|---|---|---|---|
| `cytoscape.min.js` | [cytoscape](https://www.npmjs.com/package/cytoscape) 3.35.0 | MIT | `71fa9ebec21a7ca2c40cff6aacc30d1f6464e363662ad4b2c197e1adc770cd94` |
| `layout-base.js` | [layout-base](https://www.npmjs.com/package/layout-base) 2.0.1 | MIT | `f5c66be21c9cca16c4f25a576bffbd16ed1a48181c1c2dcbb8d905ec822e76b5` |
| `cose-base.js` | [cose-base](https://www.npmjs.com/package/cose-base) 2.2.0 | MIT | `7cae9509bd36235a63a85e71c8d9fa2cd0bc1d0c1ecc5b5a737976f39d040ddf` |
| `cytoscape-fcose.js` | [cytoscape-fcose](https://www.npmjs.com/package/cytoscape-fcose) 2.2.0 | MIT | `4b1cab218d74996aa59cd8473f9239cc6398b8c1774d84d7e59ad9a68959cb57` |
| `purify.min.js` | [dompurify](https://www.npmjs.com/package/dompurify) 3.5.1 | Apache-2.0 OR MPL-2.0 | `a13be6d8a4a810f42894a3112b219d642e403146100afee22d923a0ae9476d64` |
| `marked.umd.js` | [marked](https://www.npmjs.com/package/marked) 18.4.0 | MIT | `ab94b9fb8f0be18b3f0e3e25982653014149e36edde6a16367e327f10e273bdc` |
