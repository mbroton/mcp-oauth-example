consent_page_template = """<html><body>
<h2>Consent</h2>
<p>User <b>{username}</b> will grant scopes: <code>{scopes}</code> to client <code>{client_id}</code></p>
<form method='post' action='{authorization_endpoint}'>
    <input type='hidden' name='client_id' value='{client_id}' />
    <input type='hidden' name='redirect_uri' value='{redirect_uri}' />
    <input type='hidden' name='scope' value='{scopes}' />
    <input type='hidden' name='state' value='{state}' />
    <input type='hidden' name='code_challenge' value='{code_challenge}' />
    <input type='hidden' name='code_challenge_method' value='{code_challenge_method}' />
    <input type='hidden' name='resource' value='{resource}' />
    <input type='hidden' name='csrf_token' value='{csrf_token}' />
    <button type='submit' name='action' value='approve'>Approve</button>
    <button type='submit' name='action' value='deny'>Deny</button>

</form>
</body></html>"""


login_page_template = """<html><body>
<h2>Login</h2>
<form method=post action='/login'>
    <input type='hidden' name='redirect_to' value='{redirect_to}' />
    <label>Username <input name='username' /></label><br/>
    <label>Password <input type='password' name='password' /></label><br/>
    <button type='submit'>Login</button>
</form>
</body></html>"""
