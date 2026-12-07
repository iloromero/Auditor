import sqlite3

from auditor.config import Limits
from auditor.detect import Observations
from auditor.extract import sqlite_parts
from auditor.sql_rows import sql_rows


DDL = "CREATE TABLE public.patients (mrn TEXT, diagnosis TEXT, amount DECIMAL(10,2), PRIMARY KEY (mrn));"


def findings(text):
    observations = Observations(b"fixture", "example.sql", "", "SQL dump", records=1)
    observations.text(text)
    return observations.findings


def test_sql_schema_comments_and_empty_rows_do_not_create_findings():
    text = DDL + """
-- INSERT INTO public.patients VALUES ('ignored', 'synthetic', 10);
/* COPY public.patients FROM stdin; */
INSERT INTO public.patients VALUES (NULL, NULL, NULL), ('', '', NULL);
"""
    assert findings(text) == []


def test_sql_positional_named_and_copy_rows_are_counted_per_column():
    text = DDL + """
INSERT INTO public.patients VALUES
    ('MRN-FICTIONAL', 'Sample ''quoted'', value', 10.05),
    ('MRN-FICTIONAL-2', NULL, 0);
COPY public.patients (mrn, diagnosis, amount) FROM stdin;
MRN-FICTIONAL-3\tTraining\t\\N
\\.
REPLACE INTO `different_patients` (`mrn`, `diagnosis`) VALUES ('MRN-FICTIONAL-4', 'Clinical example');
"""
    rows = list(sql_rows(text))
    assert [row.values[0] for row in rows] == [
        "MRN-FICTIONAL", "MRN-FICTIONAL-2", "MRN-FICTIONAL-3", "MRN-FICTIONAL-4",
    ]
    assert rows[0].columns == ("mrn", "diagnosis", "amount")
    assert rows[0].values[1] == "Sample 'quoted', value"
    assert rows[2].values[2] is None
    detected = findings(text)
    mrn = next(item for item in detected if item["column"] == "patients.mrn")
    assert mrn["rule"] == "mrn" and mrn["counts"]["occurrences"] == 3 and mrn["line"] == 3
    assert mrn["verdict"] == "placeholder"
    assert "MRN-FICTIONAL" not in str(detected)


def test_real_looking_sql_rows_are_real_with_row_counts():
    rows = "\n".join(f"('{name}', '{ssn}', 'E11.9')," for name, ssn in [
        ("Marguerite Okonkwo", "381-46-1703"), ("Thaddeus Villanueva", "512-73-9024"),
        ("Priyanka Desrosiers", "236-58-4417")])
    text = "INSERT INTO patients (patient_name, ssn, diagnosis) VALUES\n" + rows.rstrip(",") + ";\n"
    detected = {item["rule"]: item for item in findings(text)}
    assert detected["ssn"]["verdict"] == "real" and detected["ssn"]["counts"]["rows"] == 3
    assert detected["ssn"]["category"] == "PHI"
    assert detected["person-name"]["verdict"] == "real"


def test_sqlite_tables_stream_rows():
    with sqlite3.connect(":memory:") as database:
        database.execute("CREATE TABLE patients (mrn TEXT, diagnosis TEXT)")
        for part in sqlite_parts("", database.serialize(), Limits()):
            assert part.records == 0 and list(part.tables[0].rows) == []
        database.execute("INSERT INTO patients VALUES ('MRN-FIXTURE-9', 'Training')")
        for part in sqlite_parts("", database.serialize(), Limits()):
            # Rows stream while the in-memory scratch copy is open, as in the worker.
            assert part.records == 1
            assert list(part.tables[0].rows) == [(2, ["MRN-FIXTURE-9", "Training"])]
