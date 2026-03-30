import os
import json
from flask import Flask, redirect, session, url_for
from authlib.integrations.flask_client import OAuth
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

app = Flask(__name__)
# Flask key
app.secret_key = os.urandom(24)

oauth = OAuth(app)

# Register the OIDC
oauth.register(
    name='oidc_provider',
    client_id=os.getenv('OIDC_CLIENT_ID'),
    client_secret=os.getenv('OIDC_CLIENT_SECRET'),
    server_metadata_url=os.getenv('OIDC_DISCOVERY_URL'),
    client_kwargs={
        'scope': 'openid profile email'
    }
)

@app.route('/')
def index():
    user = session.get('user')
    if user:
        username = user.get('preferred_username', user.get('name', 'User'))
        return f'''
            <div style="font-family: Arial; padding: 20px;">
                <h1>Welcome, {username}!</h1>
                <p>You have successfully logged in with OIDC</p>
                <a href="/profile"><button style="padding: 10px; margin-right: 10px;">View Full Profile</button></a>
                <a href="/logout"><button style="padding: 10px;">Logout</button></a>
            </div>
        '''
    return '''
        <div style="font-family: Arial; padding: 20px; text-align: center;">
            <h1>OIDC Client</h1>
            <p>Click the button below to be redirected to the OIDC Provider for login</p>
            <a href="/login"><button style="padding: 15px 30px; font-size: 18px; cursor: pointer;">Login with OIDC</button></a>
        </div>
    '''

@app.route('/login')
def login():
    redirect_uri = url_for('auth_callback', _external=True)
    return oauth.oidc_provider.authorize_redirect(redirect_uri)

@app.route('/callback')
def auth_callback():
    token = oauth.oidc_provider.authorize_access_token()
    
    userinfo = token.get('userinfo')
    
    if userinfo:
        session['user'] = userinfo
        session['token'] = token
        
    return redirect(url_for('profile'))

@app.route('/profile')
def profile():
    user = session.get('user')
    if not user:
        return redirect('/') 
    
    user_data = json.dumps(user, indent=4)
    token_data = json.dumps(session.get('token', {}), indent=4)
    
    return f'''
        <div style="font-family: Arial; padding: 20px;">
            <h1>User Profile Data (ID Token parse)</h1>
            <p>Here are the claims extracted from the JWT ID Token:</p>
            <pre style="background: #eee; padding: 15px; border-radius: 5px;">{user_data}</pre>
            
            <h3>Raw token output:</h3>
            <pre style="background: #333; color: #0f0; padding: 15px; border-radius: 5px; overflow-x: auto;">{token_data}</pre>
            <br>
            <a href="/"><button style="padding: 10px;">Back to Home</button></a>
        </div>
    '''

@app.route('/logout')
def logout():
    # Clear the session
    session.pop('user', None)
    session.pop('token', None)
    return redirect('/')

if __name__ == '__main__':
    # Start the server on port 5000
    app.run(host='0.0.0.0', port=5000, debug=True)
