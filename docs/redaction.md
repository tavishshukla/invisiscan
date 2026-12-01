# Redaction

PromptFence redacts only spans returned by the selected detector. It does not modify the source string or source file.

~~~powershell
py -m promptfence scan .\prompt.txt --redact-to .\prompt.redacted.txt
~~~

The command writes a separate UTF-8 file. By default it refuses to overwrite an existing destination. Use --overwrite only when replacing that destination is intentional. A destination that is a symlink is refused, and the CLI checks that the destination is not the same file as the source.

## Offset model

Detector offsets are Python string character offsets, not byte offsets. This keeps offsets consistent for Unicode input. Findings are merged when their spans overlap, then replacements are applied from right to left so earlier offsets remain valid.

The replacement text identifies the broad finding category, for example [REDACTED:CREDENTIAL]. Normal text and JSON reports contain a masked preview rather than the original value.

## Structured data warning

Redaction is span-based, not a JSON, YAML, SQL, or programming-language rewrite. Replacing the contents of a quoted JSON string will often leave the surrounding syntax intact, but PromptFence does not parse or validate the resulting document. A value in an unquoted or syntax-sensitive location may become invalid. Always inspect and, where appropriate, validate the redacted copy before using it.

Directory redaction is not implemented. Scan directories to find locations, then redact individual files explicitly.

## Handling failures

The original file is never opened for writing. A normal redaction destination is created exclusively and an existing file is not replaced. When --overwrite is used, PromptFence writes a temporary file in the destination directory and then replaces the selected destination. The temporary file is removed if the replacement fails.
