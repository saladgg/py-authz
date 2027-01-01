/* Keycloak's templates leave these fields without a label of their own, so
   screen readers announce nothing. Sign-in works without this script. */
document.addEventListener("DOMContentLoaded", () => {
  for (const id of ["totp", "userLabel", "kc-attempted-username"]) {
    const label = document.getElementById(id)?.closest(".pf-v5-c-form__group")?.querySelector("label");
    if (label) label.htmlFor = id;
  }
  // Phones show the number keys.
  for (const id of ["otp", "totp"]) document.getElementById(id)?.setAttribute("inputmode", "numeric");
});
