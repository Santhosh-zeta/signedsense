# Web verifier

A static page that verifies SignedSense logs in the browser with WebCrypto. Nothing is uploaded: the log, the keys and the result stay on the page.

* `signedsense.js` is the verifier, written to the same rules as the Python one and tested against the same vectors (`node --test web/test/*.test.mjs`). It has no dependencies and also runs in Node 20 and later.
* `app.js`, `index.html` and `style.css` are the page. A strict Content Security Policy allows only the page's own files.
* `samples/` holds a simulated fridge log signed with a published demo key, and a copy with readings removed. `tools/make_samples.py` makes them.

To try it locally:

```bash
python3 -m http.server -d web 8000
# open http://localhost:8000
```

The page is hosted on Vercel and redeploys on every push to `main`; `vercel.json` sets a strict Content Security Policy and other security headers. The Web verifier workflow runs its tests.
