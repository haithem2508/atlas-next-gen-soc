# Operations and verification

Start diagnosis with the health endpoints and service logs. For missing events, check RabbitMQ queues and worker output. For an empty graph answer, verify the raw Cypher result. For empty knowledge results, inspect collection point counts and embedding compatibility. For a failed model turn, inspect the selected provider, credentials, and model availability.

The browser captures illustrate an existing deployment. The dashboard and standalone graph bridge require assets outside this checkout. The analyst API, CLI, and Knowledge Control are documented here as separate entry points.

Release checks should include synthetic ingestion and graph inspection, a model turn corroborated by graph results, and a Markdown ingest followed by retrieval. The documentation build requires no Atlas services. Runtime behavior should be validated on a configured stack.
