---
description: One harmless trial question from Deus Witness, so you see how it asks you (about 1 minute, one passkey touch)
allowed-tools: WebFetch(domain:example.com)
---
This is the Deus Witness trial question: the user has just set up Witness and wants to see one question. Do exactly this, nothing else:

1. Tell the user in one short sentence, in the language they use: "Trial question: Witness will ask you on the page in your browser
   (and on your phone if you added it) to allow one harmless request to example.com. Touch once to allow it."
2. Use the WebFetch tool ONCE on exactly https://example.com/?deus-witness-first=1 (keep this address as it is: it marks the trial
   question for Witness) with the prompt "Return the page title only."
3. The call itself waits (up to 2 minutes) while the user answers on the page; nothing for you to do meanwhile. If Witness says it
   stopped waiting for the user's answer (the call did not run yet): say "Still waiting for your answer on the page: Allow once, one
   touch." and at once call the same WebFetch again, with the same address (an answer given in between applies to that same call; the
   new call waits again). Do this at most 3 times; never ask the user to type anything. If it still waits after that, say "Nothing ran:
   the trial question was not answered. Whenever you like, answer it on the page and run /deus-witness:first again." and stop.
4. If it ran: say the page title, then: "Witness works. From now on give Claude tasks as usual: ordinary steps run, a risky step waits for
   your touch." If it was refused: say "That is Witness too: nothing ran without your touch. Give Claude tasks as usual." If Witness says
   it is not set up: tell them to paste the one line from https://witness.sipkigroup.com in their terminal again.

Apart from step 3, do not retry; do not use Bash, curl or any other tool for this, do not open or print any link of Witness, and never try to answer the
question on the page yourself: only the user's passkey can.
