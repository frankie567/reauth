const buttons = document.querySelectorAll("[data-passkey] button")

for (const form of document.querySelectorAll("[data-passkey]")) {
  form.onsubmit = async event => {
    event.preventDefault()
    if (buttons[0].disabled) return
    for (const button of buttons) button.disabled = true
    const alert = document.querySelector('[role="alert"]')
    alert.textContent = ""
    try {
      const start = await fetch(form.action, {method: "POST", body: new FormData(form)})
      if (start.redirected) return location.assign(start.url)
      if (!start.ok) {
        alert.textContent = start.status === 409 ? "Choose another username." : "Could not start. Try again."
        return
      }
      const options = await start.json()
      const credential = form.action.endsWith("/sign-in/start")
        ? await navigator.credentials.get({publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options)})
        : await navigator.credentials.create({publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options)})
      const finish = await fetch(new URL("finish", form.action), {
        method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(credential)
      })
      if (finish.redirected) return location.assign(finish.url)
      const result = await finish.json()
      if (finish.ok) location.assign(result.next)
      else alert.textContent = result.detail
    } catch {
      alert.textContent = "Could not use that passkey. Try again in a supported browser."
    } finally {
      for (const button of buttons) button.disabled = false
    }
  }
}
