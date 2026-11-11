# label-needs

Calls to an invented library (`widgetlib`, which no knowledge pack or list could contain). Only the calls a path could
need are asked about: a parameter reaches `send`, the result of `fetch` is returned, `Document` gets a parameter and
`save` is called on the document it made. `configure` gets only constants and its result is thrown away, so it is not
asked about, and it is counted in the report.
