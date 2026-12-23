while (true) {
  const msg = session.inbox();
  dispatch(msg, /*__HANDLER__*/);
}
