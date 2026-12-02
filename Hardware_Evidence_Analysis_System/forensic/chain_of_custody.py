class ChainOfCustody:

    def __init__(self, database):
        self.database = database

    def record(
        self,
        evidence_id,
        action,
        investigator,
        notes=""
    ):

        return self.database.add_custody_event(

            evidence_id=evidence_id,

            action=action,

            investigator=investigator,

            notes=notes
        )

    def get_history(self, evidence_id):

        return self.database.get_custody_events(
            evidence_id
        )