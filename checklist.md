# What to look for

No style, no quality, no speed. Report only what a file you read shows. For a flaw: the input,
where it goes and why nothing stops it. Read the files that answer requests first, and the
file where every request is checked, if there is one.

## Flaws

- `missing-authorization`: a signed-in person reaches a record or an action of somebody else
  (no owner or tenant check, an id taken from the request and trusted).
- `untrusted-input-query`: input of a user or another system reaches a database query
  without parameters.
- `untrusted-input-command`: such input reaches a shell command, a program's arguments, or
  code that is evaluated or deserialised.
- `untrusted-input-path`: such input becomes a file path, a redirect or an address the
  server fetches.
- `untrusted-input-page`: such input reaches a page without escaping.
- `secret-handling`: a key, password or token is logged, sent out, stored in plain form, or
  compared in a way that leaks it.
- `ci-untrusted-code`: a build or CI step runs code from a fork or a pull request while it
  holds secrets or write rights.

## Questions

It may be so on purpose, and only the owner knows. The title is one question the owner can answer
with yes or no without reading code, about people and things and not about routes or functions:
"Should anyone be able to see orders without signing in?" Never ask when the code answers it.

- `open-route`: a route reads or changes records, and neither it nor what runs before it checks
  who is asking. Not for signing in or up, health checks, public pages, or messages of another
  service whose signature is checked.
- `paid-twice`: a payment message that is delivered a second time would charge, credit or send
  something again. Not when the same state is only set once more.
- `no-limit`: one visitor or one customer can cause any number of AI, email or SMS calls, or of
  the largest ones, and nothing you read counts or stops them. A limit of the other service, or
  handling its refusal, is no limit of ours.

## Advice

Could the app run on another server than this one? Low severity. At most one of each for the whole
repository, at the clearest place, and only for code that runs in production: not for tests,
scripts, examples, or a value that is used only when a setting is missing.

- `address-in-code`: the address of a server or database is written into the code.
- `kept-on-own-disk`: uploads, sign-ins, a database or logs are kept on the server's own disk or in
  its memory, so that a new server or a second one does not have them.
- `other-database`: a different kind of database at home than in production.
