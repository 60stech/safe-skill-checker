---
name: markdown-toc
description: Build a table of contents for a Markdown file already in the project. Use when the user asks for a TOC or an index of headings.
allowed-tools: Read, Grep
---

# Markdown TOC

1. Read the Markdown file the user named.
2. List its headings in order, keeping the heading level as indentation.
3. Print the table of contents as a nested bullet list with anchor links.

This skill only reads files in the current project. It runs no scripts,
makes no network calls and needs no configuration.
