# Evaluate an investigation

An evaluation becomes reproducible when another reviewer can identify the same input, run the same query, and explain a disagreement. The network and handbook labs provide small cases with known answers. They are starting points for an experiment. No accuracy, latency or cost benchmark was collected for these chapters.

## 1. Establish ground truth

Record the fixture version and the input fields used to decide the answer. For the network lab, use the agent ID, image, process GUID, two endpoint addresses, two ports and transport. For the handbook lab, preserve the exact sentence with the four required fields. These records let someone check the result even if the model's phrasing changes.

## 2. Evaluate layers independently

| Layer | Test | Observation to record |
| --- | --- | --- |
| Parsing | Inspect how event 3 maps to typed attributes | Name, PID, GUID, addresses, numeric ports |
| Graph construction | Query process and connection separately, then query the edge | Which checkpoint first diverged from expectation |
| Tool use | Submit the same question through the analyst | Tool requested, arguments, summary and session ID |
| Retrieval | Ask the policy question with the collection pinned | Returned passage and collection |
| Synthesis | Compare final answer with the graph row and passage | Supported facts, missing facts and unsupported additions |

An answer that happens to mention port 443 can still fail the evidence check. Record whether the corresponding tool result actually supplied the observation. Conversely, an empty graph query after a fresh publish may reflect queue delay. Record whether the workers finished before classifying it as an ingestion failure.

## 3. Compare scenarios

- **Replay the fixture.** Observe whether a second submission increases the count of matching entities. Interpret counts using the merge keys in the ingestion chapter.
- **Change the process identity in a copy.** Keep the image name and endpoint, choose a new synthetic GUID and PID, then inspect whether the graph distinguishes the processes. Record the original and modified input separately.
- **Change the retrieval scope.** Use two synthetic collections containing different review instructions. Pin one collection per question and check both the returned passage and final answer.
- **Ask an unanswerable question.** Ask who authorized the connection. The fixture supplies a user field and telemetry but provides no authorization decision. Record any unsupported attribution.

## 4. Report results

For each case, capture the commit, model key, fixture, prompt, collection selection, Cypher result, tool output, and observed answer. Summarize failures by layer. If collecting timings, measure broker submission, graph visibility, first tool event and final response separately. The word-sized SSE chunks in the final synthesis phase cannot measure provider token-generation speed.

If only static inspection was possible, label the result as expected and give the source branch or query used to derive it. Reserve measured claims for observed runs with recorded conditions.
