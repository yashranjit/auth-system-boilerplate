# auth-system-boilerplate

## Process I used in this project

- First the user has to sign up with the full name, email and password, this will create user instance on db.
  The password will be hassed and stored in db.
- Second when the user comes to sign in, using the email provided, we will find if it persists on db.
  if it persists on db then we will provide a token signed using the secret key and \_id.
  Using this token user can hit other routes.
