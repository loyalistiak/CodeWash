<p align="center">
  <img src="assets/branding/codewash-logo.jpg" alt="CodeWash logo" width="480" />
</p>

# CodeWash

**Status:** Project structure created. Runtime implementation is pending.

CodeWash is being developed as a local-LLM-powered engine for policy-driven code watermark and generated-by marker removal, metadata cleanup, refactoring, validation, and provenance tracking. It preserves required attribution and records each transformation.

The initial scope targets Rust projects. Telemetry is reported for review; automatic telemetry removal is outside the initial scope.

The repository currently contains a Rust module scaffold. Both executable entry points report that processing is unavailable and return a nonzero status. Cleanup, inference, validation, and export are not implemented yet.
