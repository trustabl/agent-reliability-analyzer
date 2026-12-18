from airflow.models import BaseOperator


class TicketOperator(BaseOperator):
    template_fields = ("prompt",)

    def __init__(self, prompt: str, **kwargs):
        super().__init__(**kwargs)
        self.prompt = prompt

    def execute(self, context):
        self.render_template_fields(context)
        return self.prompt
