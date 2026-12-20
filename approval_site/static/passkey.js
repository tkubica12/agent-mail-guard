const form = document.getElementById("passkey");
const button = form.querySelector("button");
const statusLine = document.getElementById("status");
const enroll = form.getAttribute("action") === "/register";
const parse = enroll ? window.PublicKeyCredential?.parseCreationOptionsFromJSON
                     : window.PublicKeyCredential?.parseRequestOptionsFromJSON;

if (parse && PublicKeyCredential.prototype.toJSON) {
  button.disabled = false;
  statusLine.textContent = "";
  button.addEventListener("click", async () => {
    button.disabled = true;
    statusLine.textContent = statusLine.dataset.wait;
    try {
      const publicKey = parse.call(PublicKeyCredential, JSON.parse(form.dataset.options));
      const credential = enroll ? await navigator.credentials.create({publicKey})
                                : await navigator.credentials.get({publicKey});
      form.elements.credential.value = JSON.stringify(credential.toJSON());
      form.requestSubmit();
    } catch {
      statusLine.textContent = statusLine.dataset.error;
      button.disabled = false;
    }
  });
}
