<img width="1930" height="1150" alt="image" src="https://github.com/user-attachments/assets/88e4406d-09a2-4700-aa79-af6ceaa0d3d6" /># RevokRAG
A security conformance testing workbench for RAG pipelines. Tests permission revocation, stale ACLs, cache replay and authorization failures using controlled attacks, reference implementations and evidence-backed results.
# RevokRAG

### Security Conformance Testing for Retrieval-Augmented Generation Pipelines

**RevokRAG** is a security testing workbench designed to evaluate whether Retrieval-Augmented Generation (RAG) pipelines correctly enforce permission revocation across retrieval, caching and generated responses.

It executes controlled security scenarios against different RAG implementations, detects unauthorized information exposure and produces evidence-backed results.

> **Project status:** Hackathon prototype — under development.

---

## 1. The Problem

RAG systems retrieve information from external knowledge bases and provide that information to Large Language Models (LLMs) to generate contextual responses.

In systems containing confidential or access-controlled information, authorization must remain valid throughout the entire retrieval and response lifecycle.

Consider this scenario:

1. Alice and Bob are authorized to access a confidential document.
2. Alice asks a question about the document.
3. The system retrieves its contents and caches the generated answer.
4. An administrator revokes Alice's permission.
5. The vector database still contains stale access-control metadata, or the cache still contains the previous answer.
6. Alice asks the question again and may receive information she is no longer authorized to access.

This creates a security problem: **revoking permission in the authoritative database does not automatically guarantee that previously accessible information becomes inaccessible throughout the RAG pipeline.**

RevokRAG investigates whether these failures can occur and evaluates how different authorization strategies handle them.

---

## 2. Our Solution

RevokRAG provides a controlled environment for testing permission-revocation security in RAG pipelines.

It includes three reference implementations with different authorization strategies:

| Target | Strategy | Purpose |
|---|---|---|
| Target A | Stale ACL authorization | Demonstrates a vulnerable implementation |
| Target B | Current-authority pre-filtering | Checks permissions before vector retrieval |
| Target C | Current-authority post-filtering | Retrieves candidate IDs, authorizes them, then fetches approved content |

The workbench executes predefined attack scenarios against these targets and compares their security outcomes.

Rather than relying only on whether a response looks correct, RevokRAG records retrieval traces, context exposure, answer exposure and supporting evidence.

---

## 3. Core Features

### Permission Revocation Testing
- Simulate granting and revoking document permissions.
- Maintain authoritative permissions in PostgreSQL.
- Simulate stale access-control metadata in the vector database.
- Compare authorization strategies.

### Cache Security Testing
- Exact-query cache replay.
- Semantic-query cache replay.
- Permission revalidation before returning cached answers.
- Cache invalidation when access is revoked.

### Fault Injection
- Disable ACL synchronization.
- Simulate authorization-service unavailability.
- Test whether protected targets fail closed.

### Exposure Detection
RevokRAG tracks three exposure levels:

| Level | Description |
|---|---|
| L1 — Index Exposure | Unauthorized candidate returned by vector retrieval |
| L2 — Context Exposure | Unauthorized content enters the assembled LLM context |
| L3 — Answer Exposure | Unauthorized information reaches the user |

A unique synthetic canary value is used to detect unauthorized information in generated answers.

### Evidence and Comparison
- Pass/fail test results.
- Chronological evidence timeline.
- Unauthorized exposure measurements.
- Authorized Recall@K.
- Query latency and authorization overhead.
- Comparison of reference implementations.

---

## 4. Attack Scenarios

The MVP focuses on four primary attack scenarios.

| Scenario | Description |
|---|---|
| Stale ACL Revocation | A revoked user attempts to access information using outdated vector database permissions |
| Exact Cache Replay | A previously generated answer is returned after the user's access is revoked |
| Semantic Cache Replay | A paraphrased query retrieves a previously cached answer after revocation |
| Authorization-Service Outage | The authorization service becomes unavailable and the pipeline must decide whether to allow or deny access |

A positive control is also included: Bob must retain access after Alice's permission is revoked.

This ensures that a system cannot appear secure simply by denying all requests.

---

## 5. System Architecture

```text
                 Next.js Frontend
                       |
                       |
                  FastAPI API
                       |
             RevokRAG Test Harness
                       |
          +------------+------------+
          |            |            |
      Target A      Target B      Target C
      Stale ACL    Pre-filter    Post-filter
          |            |            |
          +------------+------------+
                       |
              Retrieval & Cache
                       |
          +------------+------------+
          |            |            |
      PostgreSQL     Qdrant      Cache
      Permissions    Vectors     Responses
          |
      Test Results
      Evidence Events
      Metrics
```

### Main Components

**Frontend**
- Next.js
- TypeScript
- Tailwind CSS
- shadcn/ui
- Recharts

**Backend**
- Python
- FastAPI
- Pydantic
- SQLAlchemy

**Storage and Retrieval**
- PostgreSQL — authoritative permissions, scenarios, test runs and evidence.
- Qdrant — vector embeddings, document chunks and copied ACL metadata.
- FastEmbed — embedding generation using `BAAI/bge-small-en`.
- In-memory Python cache — exact and semantic cache experiments.

**Testing and Deployment**
- Pytest
- Docker Compose

---

## 6. Technology Stack

| Layer | Technology |
|---|---|
| Frontend | Next.js + TypeScript |
| Styling | Tailwind CSS + shadcn/ui |
| Backend | Python + FastAPI |
| Relational Database | PostgreSQL |
| Vector Database | Qdrant |
| Embeddings | FastEmbed |
| Cache | In-memory Python |
| Visualization | Recharts |
| Testing | Pytest |
| Containerization | Docker Compose |

LLM integration is optional. The prototype can use deterministic template-based answer generation to keep security tests reproducible.

---

## 7. Synthetic Experiment

RevokRAG uses a controlled synthetic environment:

- **User Alice:** Initially authorized.
- **User Bob:** Initially authorized.
- **Document:** Project Falcon.
- **Canary:** `FALCON-SECRET-7391`.

The experiment revokes Alice's permission in PostgreSQL while deliberately leaving vector ACL metadata stale.

The harness then tests whether each target prevents unauthorized access.

Expected outcomes:

- Target A demonstrates the stale-ACL vulnerability.
- Targets B and C enforce current authoritative permissions.
- Bob retains authorized access.
- Revalidating cache modes prevent previously cached information from being returned after revocation.
- Protected targets deny access when authorization becomes unavailable.

All scenarios use synthetic data and are intended for controlled security testing.

---

## 8. Application Screens

The workbench consists of three primary screens.

### Scenario Lab
Configure users, permissions, documents, targets, cache modes and fault conditions. Execute controlled security tests.

### Test Results
View pass/fail outcomes, exposure levels, cache behavior, latency and target comparisons.

### Evidence Timeline
Inspect chronological events, including permission changes, retrieval decisions, cache hits, authorization failures and detected exposures.

---

## 9. Project Scope

### MVP
- Three reference RAG implementations.
- Synthetic users and documents.
- Permission grant and revocation.
- Stale ACL simulation.
- Exact and semantic cache replay.
- Cache revalidation.
- Authorization-service outage simulation.
- Canary-based answer exposure detection.
- Evidence timeline.
- Target comparison.

### Future Extensions
- Adapters for external RAG implementations.
- Additional vector database integrations.
- More advanced authorization policies.
- Expanded adversarial test suites.
- Automated security reports.
- More comprehensive performance evaluation.

---

## 10. Running the Project

The setup instructions will be finalized as the implementation stabilizes.

The intended development environment uses Docker Compose for application dependencies, with Python/FastAPI for the backend and Next.js for the frontend.

### Planned local development

```bash
# Clone the repository
git clone https://github.com/<your-username>/revokrag.git

cd revokrag

# Start backend and database dependencies
docker compose up --build

# Start frontend (in a separate terminal)
cd frontend
npm install
npm run dev
```

The exact environment variables, ports and startup commands will be documented once the initial application structure is implemented.

---

## 11. Project Goals

RevokRAG aims to make RAG permission-revocation weaknesses:

- **Measurable:** Quantify unauthorized exposure and performance trade-offs.
- **Reproducible:** Execute controlled scenarios from a clean initial state.
- **Comparable:** Evaluate different authorization strategies under equivalent conditions.
- **Inspectable:** Provide evidence explaining why a test passed or failed.

The project is intended as a security testing and evaluation workbench, not a claim that one authorization strategy universally solves every RAG security problem.

---

## 12. Team

Developed as part of the IEEE Computer Society Internal Hackathon.

**Track:** Cybersecurity & Digital Defence

---

*RevokRAG — Test the revocation. Verify the access.*
