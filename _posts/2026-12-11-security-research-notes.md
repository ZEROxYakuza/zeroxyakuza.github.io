---
title: Keeping useful vulnerability research notes
description: A reproducible way to document observations, preserve evidence, and separate
  hypotheses from verified findings.
tags:
- workflow
- research
- documentation
categories:
- Vulnerability Research
---

Good research notes make experiments reproducible. They should describe not only what happened, but also how the observation was obtained and what remains uncertain.

## Record the environment

Include the target version, operating system, relevant build options, date, and any dependencies. A conclusion that holds for one configuration may not hold for another.

## Distinguish evidence from hypotheses

An unexpected result is an observation, not automatically a vulnerability. Write down what you observed, what you think might explain it, and how you can verify the explanation.

## Document the result

- Describe the expected and observed behavior.
- Preserve relevant logs and minimal reproductions.
- Identify the conditions required for the observation.
- Note limitations and unresolved questions.

A compact, careful record is more valuable than a long report that obscures the evidence.
