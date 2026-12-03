# @sicuranext/karna-console-ui

The Karna Console UI shared by every edition, published as source (ES modules
and JSX) for a Vite build. `src/console/createConsole.jsx` returns the app from
an edition's configuration: an auth adapter, navigation entries and Settings
sections, each shown according to `GET /api/capabilities` and the caller's
permissions from `GET /api/me`. Import files by path, for example
`@sicuranext/karna-console-ui/console/createConsole.jsx`; the styles are in
`styles/` and the fonts in `assets/fonts/`.

Part of the Karna Console, see `console/README.md` in the Karna repository.
