import os
from PIL import Image, ImageDraw, ImageFont

def create_screenshot(filepath, bg_color, header_color, title_text, button_color, button_text, error_shift=0):
    # Create a 800x600 image
    img = Image.new('RGB', (800, 600), color=bg_color)
    draw = ImageDraw.Draw(img)
    
    # Draw header bar or area
    draw.rectangle([0, 0, 800, 80], fill=header_color)
    
    # Draw a simulated logo/title text in header
    font = ImageFont.load_default()
        
    # Draw title in header
    draw.text((20 + error_shift, 25), title_text, fill=(255, 255, 255), font=font)
    
    # Draw central login box
    # Outer box
    draw.rectangle([250 + error_shift, 150, 550 + error_shift, 450], outline=(200, 200, 200), width=2, fill=(255, 255, 255))
    
    # Title inside login box
    draw.text((270 + error_shift, 180), "Sign In", fill=(0, 0, 0), font=font)
    
    # Input field 1 (Email/User)
    draw.rectangle([270 + error_shift, 230, 530 + error_shift, 270], outline=(150, 150, 150), width=1)
    draw.text((280 + error_shift, 240), "Email / Username", fill=(180, 180, 180), font=font)
    
    # Input field 2 (Password)
    draw.rectangle([270 + error_shift, 290, 530 + error_shift, 330], outline=(150, 150, 150), width=1)
    draw.text((280 + error_shift, 300), "Password", fill=(180, 180, 180), font=font)
    
    # Submit button
    draw.rectangle([270 + error_shift, 360, 530 + error_shift, 400], fill=button_color)
    draw.text((370 + error_shift, 375), button_text, fill=(255, 255, 255), font=font)
    
    # Ensure directory exists
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    img.save(filepath)

def write_html(filepath, html_content):
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    with open(filepath, 'w', encoding='utf-8') as f:
        f.write(html_content)

def main():
    print("Generating dataset...")
    
    # Define directories
    base_dir = "dataset"
    real_dir = os.path.join(base_dir, "real")
    suspicious_dir = os.path.join(base_dir, "suspicious")
    
    # Brand A: Google
    google_html = """<!DOCTYPE html>
<html>
<head>
    <title>Sign in - Google Accounts</title>
</head>
<body>
    <div class="header">
        <h1>Google</h1>
    </div>
    <div class="login-card">
        <h2>Sign in</h2>
        <form action="/login" method="POST">
            <input type="email" name="email" placeholder="Email or phone" required />
            <input type="password" name="password" placeholder="Enter your password" required />
            <button type="submit">Next</button>
        </form>
        <div class="footer-links">
            <a href="/recovery">Forgot email?</a>
            <a href="/help">Help</a>
        </div>
    </div>
</body>
</html>"""
    
    # Brand B: Microsoft
    microsoft_html = """<!DOCTYPE html>
<html>
<head>
    <title>Sign in to your Microsoft account</title>
</head>
<body>
    <div class="container">
        <div class="logo">
            <h1>Microsoft</h1>
        </div>
        <div class="login-box">
            <h2>Sign in</h2>
            <form action="/auth" method="POST">
                <input type="text" name="loginfmt" placeholder="Email, phone, or Skype" required />
                <input type="password" name="passwd" placeholder="Password" required />
                <button type="submit" id="idSIButton9">Sign in</button>
            </form>
            <div class="options">
                <a href="#">Can't access your account?</a>
                <a href="#">Sign in with a security key</a>
            </div>
        </div>
    </div>
</body>
</html>"""

    # Brand C: PayPal
    paypal_html = """<!DOCTYPE html>
<html>
<head>
    <title>Log in to your PayPal account</title>
</head>
<body>
    <div class="main">
        <div class="header">
            <h1>PayPal</h1>
        </div>
        <div class="content">
            <h2>Log In</h2>
            <form action="/webapps/hermes" method="POST">
                <input type="email" name="login_email" placeholder="Email or mobile number" required />
                <input type="password" name="login_password" placeholder="Password" required />
                <button type="submit" class="button">Log In</button>
            </form>
            <div class="trouble">
                <a href="#">Having trouble logging in?</a>
            </div>
        </div>
    </div>
</body>
</html>"""

    # Suspicious 1: Google Lookalike (high HTML similarity, high visual similarity, suspicious URL)
    # The URL will be checked heuristically in the analyzer.
    google_lookalike_html = """<!DOCTYPE html>
<html>
<head>
    <title>Sign in - Google Accounts Verification</title>
</head>
<body>
    <div class="header">
        <h1>Google</h1>
    </div>
    <div class="login-card">
        <h2>Sign in</h2>
        <form action="http://secure-google-login-verification.com/steal.php" method="POST">
            <input type="email" name="email" placeholder="Email or phone" required />
            <input type="password" name="password" placeholder="Enter your password" required />
            <button type="submit">Next</button>
        </form>
        <div class="footer-links">
            <a href="#">Forgot email?</a>
            <a href="#">Help</a>
        </div>
    </div>
</body>
</html>"""

    # Suspicious 2: PayPal Lookalike (high HTML similarity, high visual similarity, suspicious URL)
    paypal_lookalike_html = """<!DOCTYPE html>
<html>
<head>
    <title>Log in to your PayPal account</title>
</head>
<body>
    <div class="main">
        <div class="header">
            <h1>PayPal</h1>
        </div>
        <div class="content">
            <h2>Log In</h2>
            <form action="http://paypal-security-update.net/login.php" method="POST">
                <input type="email" name="login_email" placeholder="Email or mobile number" required />
                <input type="password" name="login_password" placeholder="Password" required />
                <button type="submit" class="button">Log In</button>
            </form>
            <div class="trouble">
                <a href="#">Having trouble logging in?</a>
            </div>
        </div>
    </div>
</body>
</html>"""

    # Generate HTML files
    write_html(os.path.join(real_dir, "google", "page.html"), google_html)
    write_html(os.path.join(real_dir, "microsoft", "page.html"), microsoft_html)
    write_html(os.path.join(real_dir, "paypal", "page.html"), paypal_html)
    write_html(os.path.join(suspicious_dir, "google_lookalike", "page.html"), google_lookalike_html)
    write_html(os.path.join(suspicious_dir, "paypal_lookalike", "page.html"), paypal_lookalike_html)

    # Generate screenshots
    # 1. Google (white bg, blue header, blue button)
    create_screenshot(
        os.path.join(real_dir, "google", "screenshot.png"),
        bg_color=(255, 255, 255),
        header_color=(66, 133, 244),
        title_text="Google",
        button_color=(66, 133, 244),
        button_text="Next"
    )
    
    # 2. Microsoft (light gray bg, dark gray header, blue button)
    create_screenshot(
        os.path.join(real_dir, "microsoft", "screenshot.png"),
        bg_color=(240, 240, 240),
        header_color=(50, 50, 50),
        title_text="Microsoft",
        button_color=(0, 120, 212),
        button_text="Sign in"
    )

    # 3. PayPal (white bg, dark blue header, light blue button)
    create_screenshot(
        os.path.join(real_dir, "paypal", "screenshot.png"),
        bg_color=(255, 255, 255),
        header_color=(0, 48, 135),
        title_text="PayPal",
        button_color=(0, 112, 240),
        button_text="Log In"
    )

    # 4. Google Lookalike (very similar, with slight pixel shift or slightly different blue)
    create_screenshot(
        os.path.join(suspicious_dir, "google_lookalike", "screenshot.png"),
        bg_color=(255, 255, 255),
        header_color=(60, 130, 240), # slightly different blue
        title_text="Google",
        button_color=(60, 130, 240),
        button_text="Next",
        error_shift=5 # small layout shift
    )

    # 5. PayPal Lookalike (very similar, with slight pixel shift or slightly different blue)
    create_screenshot(
        os.path.join(suspicious_dir, "paypal_lookalike", "screenshot.png"),
        bg_color=(255, 255, 255),
        header_color=(2, 45, 130), # slightly different blue
        title_text="PayPal",
        button_color=(2, 110, 235),
        button_text="Log In",
        error_shift=-3
    )

    print("Dataset generated successfully!")

if __name__ == "__main__":
    main()
