/** Apart from `errors.ts` so that `api.ts` can use them without a cycle. */
export const UNREACHABLE_ERROR = "Couldn't reach the control-plane API.";
export const TIMEOUT_ERROR =
  "The control-plane API took too long to answer. If you were changing something, check whether it went through before trying again.";
