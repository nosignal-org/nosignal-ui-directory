# Custom NoSignalMaps UI Template

Copy this folder into a new public GitHub repository (for example, `yourhandle/my-custom-ui`).

1. Edit `nosignal-ui.json` (update `id`, `name`, `author`, `tokens`, `layers`, `widgets`).
2. Commit and push to `main` (and optionally tag a release like `v1.0.0`).
3. Anyone can install it directly in NoSignalMaps via:
   - **`More → Custom UIs & Community Directory → Install`**
   - Enter **`yourhandle/my-custom-ui`** (or **`yourhandle/my-custom-ui@v1.0.0`**)
4. To list it in the public Community Directory, open a PR in `nosignal-org/nosignal-ui-directory` adding `entries/<id>.json`.
