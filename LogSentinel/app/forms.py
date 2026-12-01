from flask_wtf import FlaskForm
from flask_wtf.file import FileField, FileRequired
from wtforms import PasswordField, SelectField, StringField, SubmitField
from wtforms.validators import DataRequired, EqualTo, Length, Regexp, ValidationError

EMAIL_PATTERN = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"


def password_problem(password: str, username: str = ""):
    """Return a plain message if the password is not acceptable, else None."""
    password = password or ""
    if not 8 <= len(password) <= 128:
        return "Use 8 to 128 characters."
    if password.isdigit() or password.isalpha():
        return "Mix letters and numbers (or symbols)."
    if username and username.lower() in password.lower():
        return "Password must not contain your username."
    return None


class RegisterForm(FlaskForm):
    username = StringField("Username", validators=[
        DataRequired(), Length(3, 30),
        Regexp(r"^[A-Za-z0-9_.-]+$",
               message="Use letters, numbers, dot, dash or underscore only."),
    ])
    email = StringField("Email", validators=[
        DataRequired(), Length(max=120),
        Regexp(EMAIL_PATTERN, message="Enter a valid email address."),
    ])
    password = PasswordField("Password", validators=[DataRequired(), Length(8, 128)])
    confirm = PasswordField("Confirm password", validators=[
        DataRequired(), EqualTo("password", message="Passwords do not match.")])
    submit = SubmitField("Create account")

    def validate_password(self, field):
        value = field.data or ""
        if value.isdigit() or value.isalpha():
            raise ValidationError("Mix letters and numbers (or symbols).")
        if self.username.data and self.username.data.lower() in value.lower():
            raise ValidationError("Password must not contain your username.")


class LoginForm(FlaskForm):
    identity = StringField("Username or email", validators=[DataRequired(), Length(max=120)])
    password = PasswordField("Password", validators=[DataRequired(), Length(max=128)])
    submit = SubmitField("Sign in")


class UploadForm(FlaskForm):
    logfile = FileField("Log file (.log or .txt)", validators=[FileRequired()])
    submit = SubmitField("Upload and scan")


class ReviewForm(FlaskForm):
    status = SelectField("Decision", choices=[
        ("open", "Open (not reviewed)"),
        ("confirmed", "Confirmed attack"),
        ("false_positive", "False positive (harmless)")])
    note = StringField("Note", validators=[Length(max=300)])
    submit = SubmitField("Save review")


class IpListForm(FlaskForm):
    ip = StringField("IP address", validators=[DataRequired(), Length(max=64)])
    kind = SelectField("List", choices=[("whitelist", "Whitelist (ignore this IP)"),
                                        ("blocklist", "Blocklist (flag this IP)")])
    note = StringField("Note (optional)", validators=[Length(max=200)])
    submit = SubmitField("Add to list")


class RuleForm(FlaskForm):
    name = StringField("Rule name", validators=[DataRequired(), Length(max=80)])
    severity = SelectField("Severity", choices=[("Low", "Low"), ("Medium", "Medium"),
                                                ("High", "High")], default="Medium")
    kind = SelectField("Rule type", choices=[
        ("match", "Match: one request fits a condition"),
        ("threshold", "Threshold: too many of one status from one IP, quickly")])
    field = SelectField("Field", choices=[("path", "Request path"), ("agent", "User agent"),
                                          ("method", "Method"), ("status", "Status code")])
    operator = SelectField("Condition", choices=[
        ("contains", "contains"), ("equals", "equals"),
        ("starts_with", "starts with"), ("ends_with", "ends with")])
    value = StringField("Text to look for", validators=[Length(max=200)])
    status = StringField("Status code (e.g. 404)", validators=[Length(max=5)])
    threshold = StringField("How many (e.g. 20)", validators=[Length(max=6)])
    window = StringField("Within how many seconds (e.g. 60)", validators=[Length(max=6)])
    path_contains = StringField("Only if the path contains (optional)",
                                validators=[Length(max=200)])
    submit = SubmitField("Add rule")
