import pydantic


class EmailForm(pydantic.BaseModel):
    email: pydantic.EmailStr = pydantic.Field(max_length=320)

    @pydantic.field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        return value.lower()


class CredentialsForm(EmailForm):
    password: str = pydantic.Field(min_length=1, max_length=1024)


class SignInForm(CredentialsForm):
    remember_me: bool = False


class ResetForm(pydantic.BaseModel):
    token: str
    password: str = pydantic.Field(min_length=1, max_length=1024)
