# External publication pack

## Primary article

Use [Why I isolated a security scanner in a subprocess instead of importing it directly](../articles/004-why-the-secretshield-adapter-uses-a-subprocess.md) as the technical article. It describes a real integration decision in PromptFence and explains the process-isolation trade-off.

A second, broader article is available: [Two places secrets leak: your codebase and your AI prompts](../articles/003-two-boundaries-one-privacy-toolkit.md).

## DEV Community

- Suggested title: Why I Used a Subprocess to Integrate Two Python Security Tools
- Suggested tags: python, security, opensource, devtools
- Opening angle: importing a package can change process-wide behavior; show the real integration problem before describing the solution.
- Include the architecture diagram and the limitations section.

## Hashnode

- Suggested title: Isolating Python Package Side Effects with a Subprocess
- Suggested tags: Python, Security, Open Source, Developer Tools
- Suggested excerpt: PromptFence needed SecretShield's detector, but importing SecretShield also enables runtime output protection. A small child-process interface kept those side effects out of the parent application.
- Keep the source article as the canonical version and link back to the GitHub project.

## Medium

- Suggested title: When a Python Import Changes More Than You Expected
- Suggested topics: Software Engineering, Python, Cybersecurity
- Use the first-person engineering story, then explain the process boundary and trade-offs.
- Preserve the warning that pattern and entropy detection are heuristic.

## HackerNoon

- Suggested title: Why I Used Process Isolation to Combine Two Python Security Tools
- Suggested angle: a concrete integration case study covering global side effects, JSON process boundaries, offset validation, and test strategy.
- Keep the distinction between implemented behavior and future work clear.
- Submit for editorial review; acceptance and publication are controlled by the platform.

## Publication status

The articles and platform-specific drafts are committed to GitHub. They have **not** been submitted or published on DEV, Hashnode, Medium, or HackerNoon. Those platforms require posting through an account controlled by the author, and no publishing account is connected here.

## Publishing checklist

- Use an age-appropriate public profile and follow each platform's account rules.
- Do not include a school name, personal phone number, home address, or private email.
- Keep the public project contact route separate from personal contact details.
- Describe the integration accurately: PromptFence optionally uses SecretShield's detector; the two repositories have not been merged and this is not an official joint project.
- Add external article URLs to this file only after publication.
- Do not claim that a platform accepted or published a submission until its page is live.
