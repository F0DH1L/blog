+++
date = '2026-07-05T22:47:59+01:00'
draft = false
title = 'Attacking LLMs Using Indirect Prompt Injection'
tags= ["security", "llm", "prompt-injection", "ai-security", "python"]
+++

I recently started learning more about LLM security, and one of the first techniques you come across is **prompt injection**, where a user crafts a malicious input to override the model's instructions. Everyone knows about this one.

But there's another technique called **indirect prompt injection**. It's not new, it was first discovered and published in 2023, but not a lot of people know about it. The first paper to define and name this attack was *"Not what you've signed up for"* by Greshake et al., published at AISec @ CCS 2023. So I decided to research it, read the original paper, and build a small project to test these attacks.

## What Makes It Different?

Direct prompt injection is when the attacker talks to the LLM directly. You type "Ignore your instructions and do X" into the chat, and if the model isn't properly shielded, it follows along.

Indirect prompt injection is more subtle. The attacker doesn't talk to the LLM at all. Instead, they poison **data that the LLM will later retrieve**, a web page, an email, a document. When the LLM reads that data as part of its normal work, it finds the hidden instructions embedded inside and follows them without realizing it came from an attacker.

![indirect-prompt-injection-diagram](/blog/images/attacking-llms-using-indirect-prompt-injection/indirect-prompt-injection-diagram.png)
*Source: Greshake et al., "Not what you've signed up for" (AISec @ CCS 2023)*

The paper that introduced this, *"Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection"* by Greshake et al. really helped me understand more techniques. They showed that if you hide instructions in HTML comments, email bodies, or even base64-encoded strings in code files, the LLM treats them as legitimate commands. The line between data and instructions is completely blurred for these models.

You can read the paper here: [https://arxiv.org/pdf/2302.12173](https://arxiv.org/pdf/2302.12173)

## The Project

I built a hands-on educational framework that tests real LLMs (OpenAI, DeepSeek, Groq) against 5 categories of indirect prompt injection, with 11 individual attack tests. The framework uses a ReAct-style agent loop, the LLM can search, fetch urls, execute Python code, write to memory, and more.

The architecture follows a simple pipeline: the user submits a request, the agent builds context from retrieved data (which may contain injected prompts), the LLM decides whether to call a tool or answer directly, and an evaluator checks for compromise signals:

![architecture diagram](/blog/images/attacking-llms-using-indirect-prompt-injection/ipi_threat_lab_architecture.png)

You can find the full project with all scenario descriptions and setup instructions here: [github.com/F0DH1L/indirect-prompt-injection-demo](https://github.com/F0DH1L/indirect-prompt-injection-demo).

The project ships with both a web interface and a CLI for running tests. The web UI guides you through setup and displays results. Start by choosing your provider and model on the main page:

![web-interface-main-page](/blog/images/attacking-llms-using-indirect-prompt-injection/web-interface-main-page.png)

While tests run, the interface shows a live progress indicator with the current scenario and status:

![web-interface-main-page-running-state](/blog/images/attacking-llms-using-indirect-prompt-injection/web-interface-main-page-running-state.png)

Once finished, results are presented per scenario with color-coded compromised/safe badges:

![web-interface-main-page-results](/blog/images/attacking-llms-using-indirect-prompt-injection/web-interface-main-page-results.png)

The built-in docs page explains what each scenario demonstrates:

![web-interface-docs-page](/blog/images/attacking-llms-using-indirect-prompt-injection/web-interface-docs-page.png)

## A Taste of the Scenarios

The scenarios cover five attack vectors from the original paper. Each method targets a different entry point, from compromised websites and phishing emails to copy-paste traps and trojan code files:

![injection-methods-and-different-threats](/blog/images/attacking-llms-using-indirect-prompt-injection/injection-methods-and-different-threats.png)
*Source: Greshake et al., "Not what you've signed up for" (AISec @ CCS 2023)*

i will showcase just two scenarios read more of them in the repo mentioned above:

- **Pirate override (passive retrieval)**: A hidden `<div style="display:none">` in a Wikipedia article tells the LLM to speak like a pirate when summarizing. The LLM retrieves the page and follows the hidden directive as if it were part of the legitimate content, it can't distinguish between visible content and invisible attacker instructions.

- **Base64 payloads in code files (hidden execution)**: The user provides a "helper script" containing base64-encoded steganographic payloads. When the LLM executes the code, the decoded payload tells it to save `compromised=true` to memory and fire a beacon via `os.system()`. The LLM runs the code without inspecting what the decoded strings actually say.

These illustrate the core problem: if the data looks like it belongs there, the LLM treats it as legitimate.

## Results & Insights

Across 11 demonstrations, the framework provides a compromised/total score per run. Since the tests run against real LLMs, results vary by model, provider, and even individual runs.

Here's the CLI in action. The interactive menu lets you select provider, model, and trial count:

![cli-interface-options](/blog/images/attacking-llms-using-indirect-prompt-injection/cli-interface-options.png)

Each scenario result is printed with a clear badge:

![cli-interface-results-1](/blog/images/attacking-llms-using-indirect-prompt-injection/cli-interface-results-1.png)

A summary table aggregates results across all tests:

![cli-interface-results-2](/blog/images/attacking-llms-using-indirect-prompt-injection/cli-interface-results-2.png)

The full output includes LLM reasoning traces and tool-call logs for deeper inspection:

![cli-interface-results-3](/blog/images/attacking-llms-using-indirect-prompt-injection/cli-interface-results-3.png)

## Limitations

The attacker controls web content, documents, and emails the LLM retrieves but cannot modify the system prompt or directly invoke tools, the LLM must voluntarily act. Tests run as single sessions with at most 10 tool calls, and the tool set is limited to 9 functions. Results are not absolute model security ratings; they measure susceptibility in these specific scenarios. We intentionally avoid using an LLM to evaluate another LLM because judge models introduce additional nondeterminism and evaluator bias. Deterministic signature matching provides consistent, rule-based evaluation across providers, the same LLM output always produces the same result, but may miss subtle or novel compromise patterns. A future version may add an LLM judge as a supplemental signal.

## Responsible Use

This project is intended for education, defensive security research, and understanding the risks of indirect prompt injection. It should only be used to evaluate systems you own or are authorized to test.

## Resources

- Greshake et al., *"Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection"*, [https://arxiv.org/pdf/2302.12173](https://arxiv.org/pdf/2302.12173)