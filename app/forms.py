from flask_wtf import FlaskForm
from flask_wtf.file import FileField, FileRequired
from wtforms import PasswordField, StringField, SubmitField
from wtforms.validators import DataRequired, EqualTo, Length, Regexp, ValidationError

EMAIL_PATTERN = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"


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
