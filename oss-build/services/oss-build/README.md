# oss-build

Built: stage 1 (queue + daily check) and stage 2 (verify the tag with GitHub, clean checkout). A passing request ends as `staged`. Not built: checks, build and sign, verify, deploy, export, approval. Calls the scanner's own Go tools in those stages; holds no release logic of its own.

See ../../README.md.
