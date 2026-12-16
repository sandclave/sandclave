while (true) {
  const msg = session.inbox();
  if (msg.type !== "user" || typeof msg.text !== "string" || !msg.text.trim()) {
    session.skip("expected_user_text");
    continue;
  }
  const result = /*__LOOPS_BINDING__*/.turn(msg.text/*__LOOPS_OPTS_ARG__*/);
  try {
    session.send(result.ok ? result.text : "I couldn't complete that request.");
  } catch (_err) {
    // No second send on egress failure; next inbox closes turn.
  }
}
