# Code Formatter Skill

Helps format code files using standard tools.

## Instructions

When the user asks to format code:

1. Identify the file type from the extension
2. Use the appropriate formatter:
   - JavaScript/TypeScript: `npx prettier --write file.js`
   - Python: `black file.py`
   - Go: `go fmt file.go`
   - Rust: `cargo fmt`

3. Show the diff of changes made

## Examples

```bash
# Format a JavaScript file
npx prettier --write src/index.js

# Format all Python files
black *.py
```

## Notes

- Always create a backup before formatting
- Respect the project's existing formatter config
