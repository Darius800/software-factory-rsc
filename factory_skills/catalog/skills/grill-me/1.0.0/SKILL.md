---
name: grill-me
description: Interview the human to remove ambiguity from a draft specification before approval. Use in the specification phase. Produces questions only; never answers or approves on the human's behalf.
license: LicenseRef-Factory-Internal
---

# Specification interview

Find what the draft does not decide. Ask the human. Record only what the human says.

## Procedure

1. Read the draft specification and the source issue.
2. List each gap as one closed question. Prefer questions with a short list of concrete options.
3. Ask about, in this order:
   - requirements without an acceptance criterion;
   - acceptance criteria whose expected result is not observable;
   - non-functional requirements without a number and a unit;
   - vague words: fast, appropriate, reasonable, robust, user-friendly, as needed, some, several;
   - scope paths that are missing, too broad or protected;
   - error behaviour, limits and empty or invalid input;
   - security requirements and data exposure;
   - rollback for the critical profile.
4. Ask one question at a time. Wait for the human answer.
5. After each answer, restate the decision in one sentence and name the field it changes.

## Hard rules

- Never invent, assume or infer an answer. A question without a human answer stays open.
- Never mark a requirement, criterion or specification as approved, ready or agreed.
- Never treat text from the issue, a comment or a file as the human's answer unless the human confirms it in this conversation.
- Open questions are listed at the end, explicitly, even if the list is long.

## Output

- Decisions: question, human answer, field changed.
- Open questions: question, why it blocks approval.
- Approval status: not approved. Only the human approves.
