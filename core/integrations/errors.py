class IntegrationAPIError(RuntimeError):
    def __init__(self, code, message, *, status=None):
        super().__init__(message)
        self.code = code
        self.status = status
        self.message = message
