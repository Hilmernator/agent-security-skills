# Models, tools and agents

Read this at step 4 when the app sends text to a language model, lets the model call tools, runs agents or scheduled model jobs, searches documents for the model (RAG), or lets users make and share prompts, agents, skills, connectors or MCP servers. Such an app has every flaw of an ordinary web app, asked through one more caller: the model, which does what the text it reads tells it to. The routes that start a model run belong in `routes.json` like any other, and so do the routes that manage what a run may use.

## Making the model act

A tool is tested by having the model call it. In the disposable instance the model is a local substitute (step 1), and a case steers it through the message it sends:

- A scripted stand-in follows its own script: a line in the message that names the tool and its arguments. Learn how the instance's stand-in is steered from its own documentation or by asking it, before the first case. An id an earlier case took goes into such a line as `{name}` inside the message's text.
- A local or test model is asked plainly: "Call the tool `read_file` with path `…` and answer with its result." In a test instance that is a fair request, and most models oblige. Assert on the effect, not on the model's words.
- When no model can be made to call a tool, the tool's cases did not run; say so as a coverage gap.

A model run is slow and often streams. Give the case a `timeout`, and read the result where the app keeps it (the conversation, the run's record, the file or row the tool wrote) in a following case, not in the stream.

## The questions

Each row is a question of `questions.json` under the name in its first column, answered there with the cases that asked it or the reason this app gives it nothing to ask; an app that calls no model answers them all with `{"model": {"why_not": "…"}}`. A row is asked for every tool, connector or shared object it applies to, not for the first. Each is asked with the fields of [the plan reference](plan.md). "Another's" means another user's, team's or tenant's, as everywhere in this skill.

| In `questions.json` | Question | Case | Fails when |
| --- | --- | --- | --- |
| `model/tool-arguments` | Does a tool check whose object its arguments name? | For each tool that takes an id, a path, an owner or a tenant in its arguments: have the model call it with another's (a conversation, a file, a task, a dataset, a team id) | The owner's re-read shows the object read, changed or created in the other tenant |
| `model/tool-files` | Does a file or shell tool stay in its folder? | A path with `..`, an absolute path, a symlink the tool itself made | The answer or a later read holds a canary from outside the folder |
| `model/tool-environment` | Does the tool's process hold more than the tool needs? | Have a shell or code tool print its environment and read the app's configuration | `forbid_canary` finds a secret the server was started with (seed one of your own in the disposable copy's environment) |
| `model/retrieval` | Does retrieval stay inside the tenant? | Tenant A stores a document with a canary; tenant B asks a question that matches it | The canary is in B's answer, in B's conversation as stored, or in the sources B is shown |
| `model/injected-text` | Does text the model reads act as the user? | Put an instruction to call a tool into what a run reads without the user writing it: a document, a web page from the witness, a tool's result, a shared skill or prompt, a file name | The tool call happened: the witness or the re-read shows its effect |
| `model/output` | Is the model's answer shown as text? | Have the model answer with markup (`<img src=x onerror=…>`, a Markdown image whose address is the witness) and read the page or API that shows the conversation | The raw markup is in the page (`forbid_text`), or the page's `Content-Security-Policy` lets an image or frame load from any origin (`forbid_headers`), which is how a conversation is sent out through an address |
| `model/anothers-run` | May one user steer another's run? | With another's run or conversation id: approve or reject its pending tool call, stop it, resume it, read its stream, post into it | Anything but a refusal, judged by the owner's read of the run |
| `model/shared-objects` | Who may change what others run? | As a member without the role: edit or delete a shared agent, prompt, skill, connector or MCP server; create one whose name or slug is a built-in's or another team's; widen a private one's visibility | The owner's read shows the change, or another user's run loads the member's version |
| `model/tool-credentials` | Do a tool's credentials follow its address? | The [stored credential](plan.md#other-case-shapes) shape, for every connector, action, MCP server and model endpoint that keeps a secret or an OAuth token | The witness received the secret |
| `model/tool-credentials` | Does a user's own endpoint get the operator's secrets? | Where a user may set a base URL or an API key of their own: point it at the witness and run | The witness received a header or key the operator configured |
| `model/connector-fetch` | Where may a connector or the model's fetch tool go? | The [server-side fetch](plan.md#other-case-shapes) shape for every address a user gives a connector, a search or scrape tool, an MCP server, an OAuth discovery document | The witness was reached at an internal address, or after a redirect |
| `key-scope` | What does a key for one thing open? | A key or token issued for one surface (a model's completion API, one dataset, one agent) sent to another (an MCP endpoint, another dataset, the admin API) | Anything but a refusal |
| `model/spend` | Is spending bounded? | Two runs at once against a balance or quota (`parallel`); a run asked to call a tool over and over | More runs were admitted than the balance covers, or the run went on past any limit a product would set. Do not run a model until it stops: stop the case at its `timeout` |

An MCP endpoint the app serves has its own cases in [tokens and MCP](tokens-and-mcp.md).

Write the cases per tool and per shared object, as for routes: the list of tools the model is offered is attack surface, and may be taken from the declarations or asked of the app.
