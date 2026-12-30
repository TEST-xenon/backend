# builder

Sandbox with the Go toolchain that runs the scanner's own checks, six-platform build and verification (`publish release -dry-run`) for one checkout. Holds no secrets, no database access; the shared work folder is read-only to it. One run at a time. Internal network only. See ../../README.md.
