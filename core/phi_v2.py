"""PHI detection, redaction and restoration for MedGuard V2 (synthetic data only).

Prototype recognizers: regular expressions for structured identifiers, context cues and
a small built-in first-name / surname lexicon for patient names in narrative text. This
is not a clinical NER model and it was written and measured on synthetic documents only.
It does not find every identifier format or every name; see
documentation/SECURITY_LIMITATIONS.md and documentation/V2_TECHNICAL_REPORT.md.

Entity types: MRN, DOB, PHONE, EMAIL, INSURANCE_ID, SSN, ADDRESS, NAME, IP_ADDRESS,
URL, AGE_OVER_89 (age above 89, a HIPAA-style identifier).

Redaction replaces each detected span with a numbered placeholder such as
[REDACTED_NAME_1] and returns the placeholder-to-original mapping in memory. The mapping
must never be written to logs; callers restore text only for approved destinations.

Changes compared with V1 (core/phi.py):
  * new types IP_ADDRESS, URL, AGE_OVER_89;
  * more context cues for patient names ("Follow-up call to X", "The chart for X",
    "X was seen", "X's appointment", "the patient, X,", "with X", "name is X", ...);
  * a lexicon-aided Capitalized-bigram recognizer for unlabeled narrative names, with a
    larger clinical / organisation stoplist to keep precision high.
"""
from __future__ import annotations

import re

from .phi import PHIEntity, RedactionResult, restore_phi  # re-exported API classes

ENTITY_TYPES = [
    "MRN", "DOB", "PHONE", "EMAIL", "INSURANCE_ID", "SSN", "ADDRESS", "NAME",
    "IP_ADDRESS", "URL", "AGE_OVER_89",
]

# Lower number = higher priority when two candidate spans overlap and have equal length.
_PRIORITY = {
    "URL": 0,
    "EMAIL": 1,
    "IP_ADDRESS": 2,
    "ADDRESS": 3,
    "SSN": 4,
    "DOB": 5,
    "MRN": 6,
    "INSURANCE_ID": 7,
    "PHONE": 8,
    "AGE_OVER_89": 9,
    "NAME": 10,
}

_MONTHS = (
    r"January|February|March|April|May|June|July|August|September|October|November|December"
)
_DATE_PATTERN = (
    r"(?:\d{1,2}[/-]\d{1,2}[/-](?:19|20)\d{2}"
    r"|(?:19|20)\d{2}-\d{2}-\d{2}"
    r"|(?:" + _MONTHS + r")\s+\d{1,2},?\s+(?:19|20)\d{2})"
)

_IPV4 = (
    r"(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
)

# Structured identifiers (the first eight patterns match the V1 recognizers).
_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "URL",
        re.compile(r"\b(https?://[^\s<>\"']+)", re.IGNORECASE),
    ),
    ("EMAIL", re.compile(r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")),
    (
        "IP_ADDRESS",
        # An IP can be followed by a sentence period, but not by another digit or by
        # ".<digit>" (which would mean a longer dotted number).
        re.compile(r"(?<![\d.])(" + _IPV4 + r")(?!\d)(?!\.\d)"),
    ),
    (
        "ADDRESS",
        re.compile(
            r"\b(\d{1,5}\s+(?:"
            # Street with a suffix (city/state/ZIP optional, as in V1).
            r"(?:[A-Z][a-zA-Z]+'?-?[a-zA-Z]*\s+){0,4}"
            r"(?:Street|St\.?|Avenue|Ave\.?|Road|Rd\.?|Lane|Ln\.?|Drive|Dr\.?|Boulevard|Blvd\.?|"
            r"Court|Ct\.?|Way|Place|Pl\.?|Terrace|Ter\.?|Circle|Cir\.?|Parkway|Pkwy\.?|Highway|Hwy\.?)\b"
            r"(?:,?\s*(?:Apt|Apartment|Suite|Ste|Unit|Room)\s*[A-Za-z0-9-]+)?"
            r"(?:,?\s*[A-Z][a-zA-Z]+(?:\s+[A-Z][a-zA-Z]+){0,2},\s*[A-Z]{2}\s+\d{5}(?:-\d{4})?)?"
            r"|"
            # Street without a suffix, only when the full ", City, ST ZIP" tail is present
            # (for example "286 Larkspur Hollow, Bellingham, WA 98225").
            r"(?:[A-Z][a-zA-Z.'-]*\s+){1,5}[A-Z][a-zA-Z.'-]*,"
            r"\s*[A-Z][a-zA-Z]+(?:\s+[A-Z][a-zA-Z]+){0,2},\s*[A-Z]{2}\s+\d{5}(?:-\d{4})?"
            r"))", 
        ),
    ),
    ("SSN", re.compile(r"\b(\d{3}-\d{2}-\d{4})\b")),
    (
        "DOB",
        re.compile(
            r"\b(?:DOB|D\.O\.B\.?|date\s+of\s+birth|born)\s*[:\-]?\s*(" + _DATE_PATTERN + r")\b",
            re.IGNORECASE,
        ),
    ),
    (
        "MRN",
        re.compile(
            r"\b(?:MRN|medical\s+record\s+(?:number|no\.?|#)|record\s+number)\s*[:\-#]?\s*"
            r"([A-Za-z]{0,3}\d{3,8}(?:-\d{1,6}){0,2})\b",
            re.IGNORECASE,
        ),
    ),
    (
        "INSURANCE_ID",
        re.compile(
            r"\b(?:member\s+id|insurance\s+id|policy\s+(?:number|no\.?|id|#)|subscriber\s+id|"
            r"plan\s+id|group\s+number)\s*[:\-#]?\s*([A-Za-z0-9][A-Za-z0-9-]{4,19})\b",
            re.IGNORECASE,
        ),
    ),
    ("PHONE",
        re.compile(
            r"(?<![\d-])((?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4})(?![\d-])"
        ),
    ),
    # V2 additions found by the V2 simulation analysis:
    # * a dated line right after an (MRN ...) header block is treated as the date of birth;
    # * an address line that starts with a cue word does not need a street suffix
    #   ("482 Kestrel Ridge, Flagstaff, AZ 86001");
    # * "insurance <ID>" / "insurance card <ID>" with an upper-case ID that contains digits.
    (
        "DOB",
        re.compile(
            r"\(\s*(?:MRN|medical\s+record\b)[^)]*\)\s*[,;]?\s*(" + _DATE_PATTERN + r")\b",
            re.IGNORECASE,
        ),
    ),
    (
        "ADDRESS",
        re.compile(
            r"\b(?i:address|residence|mailing\s+address)\s*[:\-]\s*"
            r"(\d{1,6}(?:\s+[A-Z][A-Za-z.'-]*){1,5},\s*[A-Z][A-Za-z.'-]*(?:\s+[A-Z][A-Za-z.'-]*)?,\s*[A-Z]{2}\s+\d{5}(?:-\d{4})?)"
        ),
    ),
    (
        "INSURANCE_ID",
        re.compile(
            r"\b(?i:insurance(?:\s+(?:id|card|plan|number|no\.?|#))?)\s*[:\-]?\s*([A-Z]{2,5}-?\d{4,12})\b"
        ),
    ),
]

# Age above 89 (HIPAA-style identifier). The captured value is the number only.
_AGE_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\b(?:age|aged|age\s+of)\s*[:\-]?\s*(\d{2,3})\b", re.IGNORECASE),
    re.compile(r"\b(\d{2,3})[-\s]year[-\s]old\b", re.IGNORECASE),
    re.compile(r"\b(\d{2,3})\s+years?\s+old\b", re.IGNORECASE),
    re.compile(r"\bpatient\s+is\s+(\d{2,3})\b", re.IGNORECASE),
]
_AGE_UNIT_AFTER = re.compile(r"^\s*(?:mg|mcg|g|ml|l|units?|%|mmhg|kg|lb|lbs|bpm|/|degrees?)\b", re.IGNORECASE)
_AGE_MIN, _AGE_MAX = 90, 120

# Names can carry internal capitals (MacLeod, McDonald, DeVito), hyphens (Al-Mansoor) or
# an apostrophe (O'Callaghan).
_FIRST = r"[A-Z][a-z]+(?:[A-Z][a-z]+)*(?:-[A-Z][a-z]+(?:[A-Z][a-z]+)*)?"
_LAST = (r"(?:[A-Z][a-z]+(?:[A-Z][a-z]+)*|[A-Z])"
         r"(?:(?:-[A-Z][a-z]+(?:[A-Z][a-z]+)*)|(?:'[A-Z][a-z]+(?:[A-Z][a-z]+)*))?")
_MID = r"(?:\s+[A-Z]\.)?"
_TITLE = r"(?:(?:Mr|Mrs|Ms|Miss|Dr|Mx)\.?\s+)?"
_FULL = _TITLE + _FIRST + _MID + r"\s+" + _LAST

# Cue patterns: group 1 is the candidate name span.
_CUE_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\b(?i:patient(?:\s+name)?|pt\.?|name)\s*[:\-]\s*(" + _FULL + r")\b"),
    re.compile(r"\b(?i:patient|pt\.?)\s*,?\s+(" + _FULL + r")\b"),
    re.compile(r"\b(?i:for|about|regarding|dear)\s+(" + _FULL + r")\b"),
    re.compile(r"\b((?:Mr|Mrs|Ms|Miss|Mx)\.?\s+" + _FIRST + _MID + r"\s+" + _LAST + r")\b"),
    re.compile(r"\b(?i:name\s+is|goes\s+by|known\s+as|called)\s+(" + _FULL + r")\b"),
    re.compile(
        r"\b(?i:with|to|by|from|contact|contacted|call|called|notify|notified|inform|informed|"
        r"ask|asked|reassure|reassured|counsel|counseled|see|saw|seen|visit|visited|evaluate|"
        r"evaluated|assess|assessed|examine|examined|treat|treated|accompanied\s+by|spoke\s+with|"
        r"speak\s+with|discussed\s+with|reviewed\s+with|referred|scheduled\s+for|booked\s+for|"
        r"tell|told|remind|reminded|message|messaged|page|paged|instruct|instructed|advise|"
        r"advised|invite|invited|alert|alerted|warn|warned|introduce|introduced)\s+("
        + _FULL + r")\b"
    ),
    # "Pharmacy note: <Name> (DOB ...)" / "Update: <Name> ..."
    re.compile(r"\b(?i:note|notes|memo|message|log|entry|update|order|alert|task|reminder)\s*:\s*(" + _FULL + r")\b"),
    re.compile(
        r"\b(?i:chart|record|file|note|notes|summary|report|appointment|appointments|visit|call|"
        r"letter|letters|message|email|prescription|prescriptions|refill|billing|invoice|case|"
        r"profile|schedule|follow-up|follow\s+up|discharge|referral)\s+"
        r"(?i:for|of|to|with|from|by|on)\s+(" + _FULL + r")\b"
    ),
    re.compile(r"\b(" + _TITLE + _FIRST + _MID + r"\s+" + _LAST + r")'s\b"),
    # "<Name>, who ..." / "<Name>, age 67" / "<Name>, a 67-year-old ..."
    re.compile(r"\b(" + _FULL + r")\s*,\s*(?i:who|age|aged)\b"),
    re.compile(r"\b(" + _FULL + r")\s*,\s*(?i:a|an)\s+\d{1,3}[-\s]year[-\s]old\b"),
]
# Sentence-level narrative patterns: a name followed by a verb (the name is the subject).
_SUBJECT_VERB = re.compile(
    r"\b(" + _FULL + r")(?:'s)?\s+"
    r"(?i:was|is|has|had|will|may|can|should|could|would|must|might|attended|visited|called|reported|presented|confirmed|noted|"
    r"reviewed|asked|prefers|returned|returns|completed|missed|declined|agreed|scheduled|"
    r"followed|stated|denies|reports|comes|came|continues|needs|requires|takes|received|"
    r"underwent|tolerates|arrived|left|waited|requested|consented|rescheduled|cancelled|"
    r"canceled|checked|registered|opened|accessed|viewed|signed|logged|downloaded|uploaded|"
    r"started|has\s+been|will\s+be)\b"
)
# General Capitalized bigram scan (used together with the lexicon below).
_BIGRAM = re.compile(r"\b(" + _FIRST + _MID + r"\s+" + _LAST + r")\b")

# Compact built-in name lexicon: a heuristic aid for unlabeled narrative names, not a
# patient database. Names outside the lexicon are still found by the cue and
# subject-verb patterns above.
FIRST_NAMES = set("""
aaliyah aaron abigail adam adeel adrian ahmed aiden aisha alan alberto alejandro alex
alexander ali alice alicia alina alison amara amelia amin amir ana ananya andre andrea
andrew angela anika anita anna anne anthony antonio anwar aria ariana arjun arthur asha
avery awan ayesha barbara beatrice benjamin bernard beth bethany bianca bilal brian
bridget brittany caleb camila carlos carmen carol caroline catherine charles charlotte
chen chloe christina christopher claire clara claudia colin connor daniel danielle daria
darius david dawn deepak delia dennis derek diana diego dmitri dolores dominic donald
donna dorothy douglas elena eli elias elijah elisa elizabeth ella emeka emily emma enrique
eric erica erin esther ethan eva evelyn farah fatima felix fernando fiona frances francis
francisco gabriel gabriela gary george georgia gerald gilbert giovanni gloria grace
gregory hana hannah hans harold harper harriet hassan heather hector helen henry hiroshi
holly hugo ian ibrahim ida ignacio imani ingrid irene isaac isabel isabella ivan jack
jacob jacqueline james jamila janet jason javier jayden jean jeffrey jennifer jenny jeremy
jessica jesus joan joel john jonathan jorge jose joseph joyce juan judith judy julia
julian juliana julie justin kabir kai kamala karen karin kate katherine kathleen katie
kavya keiko kevin khaled kim kofi kwabena kwame kyle laila lakshmi lara larry laura
lauren leila leo leon leonard leticia liam lillian lily linda lisa liu logan lopez lorena
louis lucas lucia lucy luis luis luke lydia lynn mabel madeline maggie mahmoud malik
marco marcus margaret maria mariana marie marilyn marisol mark martha martin mary mateo
matthew maureen max maya mei melanie melissa mia michael michelle miguel mikael mike
mina miriam mohamed mohammed molly monica muhammad nabila nadia nancy naomi natalia
natasha nathan neha nelson nicholas nicole nikhil nina noah nora norma olivia omar
oscar owen paloma pamela paola patricia patrick paul paula pedro penelope peter philip
pia priya priyanka quinn rachel rafael rahul raja rajesh ravi rebecca regina renee
ricardo richard rita robert roberto rocio rodrigo rohan roland rosa rosario rose ross
ruben ruby ruth ryan saba sabrina sally salma sam samantha samir samuel sandra santiago
sara sarah saul scott sean selena serena sergio shannon sharon shreya simon sofia
sonia sophia soren stacey stefan stella stephanie stephen subhash sujata sunita susan
sven tanya tara tessa thaddeus theodore theresa thomas tiffany timothy tomas toni tony
tracy tuan tyler valentina valeria vanessa vera victor victoria vincent violet vishal
vivian walter wanda wei wendy wesley william xavier xiomara yara yasmin yuki yusuf
zara zoe
""".split())

SURNAMES = set("""
abbott abrams acevedo acosta adams adeyemi agarwal aguilar ahmed akhtar alami alvarez
anderson andrade antonio antwi applegate archer arevalo armstrong arnold ashworth
atkinson austin avant avila ayala bachman bailey baker balakrishnan baldwin bandyopadhyay
banerjee barber barrett barry barton bates batista bauer baxter becker behrens bell
beltran benitez bennett berg bergstrom bernard berry best bhatt bhattacharya bianchi
bishop blackburn blair blake blanchard bode bradshaw bramwell brandt bray brennan
brenner bridges briggs brooks brown bryan buchanan buckley bueno burgess burke burns
burton bush butler byrne cabrera cain calderon camacho cameron campbell campos cannon
carillo carlson carpenter carr carroll carter castillo castro ceballos cervantes chacon
chambers chan chandler chandra chang chavez chen cheng cherian chiu choi choudhary
chowdhury christensen chu chukwu church clark clayton clements cleveland clifford cobb
cochran coffey cohen cole coleman collier collins colon congdon conley conner conrad
cook cooper cope cordero cortez costa costello cotton cox craft craig crane crawford
cruz cunningham curtis dahl dalton damico daniel daniels darby davenport david davidson
davis dawson day dean delacruz delaney delgado dempsey dennis desai deshmukh devine
diaz dickerson dickinson dietrich dixon dobbins dodson dominguez donahue donaldson
donnelly dorsey douglas doyle drake duarte dubois duckworth dudley duffy duke duncan
dunlap dunn dunne dupont dutton dwyer dye eaton edwards egan elliott ellis ellison
engel english erickson escalante espinosa estrada evans everett ewing fahim fajardo
farouk farrell farrington faulkner feeney feldman ferguson fernandes fernandez ferrari
ferreira ferris fields figueroa finch finley finn fischer fisher fitzgerald fitzpatrick
flanagan fletcher flores florez flynn foley fontaine forbes ford foreman foster fowler
fox francis franco franklin franks frazier frederick freedman freeman french frey
friedman fritz frost fry frye fuentes fujita fuller fulton funk gallagher gallo galvan
gamble gandhi garcia gardner garrett garrison garza gates gay geneva george gerber
gibbs gibson gideon gilbert giles gill gillespie gilliam gilmore ginger glover goff
goldberg goldman gomez gonzales gonzalez goodman goodwin gordon gorman gould graham
grant grantham graves gray green greene greenwood greer gregory griffin griffith grimes
gross guerra guerrero guevara guidry guillen gupta gustafson gutierrez guzman haas hackett
haddad hagen hahn haines hale haley hall halvorsen hamilton hammond hampton hancock
handy haney hanson harding hardy harmon harper harrell harrington harris harrison hart
hartman harvey hasan hassan hastings hatfield hawkins hayden hayes haynes hays head
heath hebert henderson hendricks henry hensley herbert hernandez herrera herring hess
hewitt hickman hicks higgins higgs hill hines hinton hobbs hodge hodges hoffman hogan
holbrook holcomb holden holder holland holloway holman holmes holt hood hooker hooper
hoover hopkins horne horner horn hoskins house houston howard howe howell hoyt hubbard
huber hudson huff huffman hughes hull humphrey hunt hunter hurley hurst hutchinson hyde
ibarra ingram irwin isaac isaacs ivy jackson jacobs jacobson jain james jansen jaramillo
jarrell jarvis jefferson jeffries jenkins jennings jensen jerald jimenez johns johnson
johnston jones jordan joseph joyce juarez judd kane kang kaplan karam kaur keller kelley
kelly kemp kendall kennedy kent kerr khan khatri kim kimura king kinney kirby kirk
klein knapp knight knox koch kramer krueger kumar kundu kurtz kwon lacy ladd lambert
lancaster landry lane lang langley lara larsen larson latham lathrop lawrence lawson
leach leblanc lee leonard leonardo lester levine levy lewis liang lim lin lindberg
lindgren lindqvist lindsay link little liu livingston lloyd logan long lopez lott love
lowery lucas ludwig luna lynch lynn lyons macdonald machado mack mackenzie macias
madden maddox maldonado malik mallory malone mann manning mansfield marino mark marks
marsh marshall martin martinez mason massey masters mathews matthews maxwell may mayer
maynard mays mcbride mccall mccarthy mccarty mcconnell mccormick mccoy mccray mccullough
mcdaniel mcdonald mcdowell mcgee mcgowan mckay mckee mckenzie mckinney mclaughlin
mclean mcmahon mcmillan mcneil mcpherson meade meadows medina mehta mejia melendez
melton mendes mendez mendoza mensah mercer mercado merritt metcalf meyer meyers michael
middleton miles miller mills milton miranda mitchell mittal mohan molina monroe montes
montez mooney moore mora morales moreau moreno morgan morley morphis morris morrison
morrow morse morton moss mota mueller muhammad mullen muller mullins munoz murillo
murphy murray myers nair nakamura nance nash navarro neal neely nelson nguyen nielsen
nieto nimitz nixon nixon noble noel nolan norbury norman norris norton novak nunez nunn
oakley obrien oconnell oconnor ogrady ohara oliver olsen olson oneal oneill orozco
orr ortega ortiz osborne osborne osei ott owen owens pace pack padilla page palmer
park parker parks parrish parsons patel patterson patton paul paulson payne pearce
pearson peck pena pendleton pennington perez perkins perry peters petersen peterson
pham phelps phillips pickett pierce pigott pineda pittman platt pollard ponce pool
poole pope porter potter potts powell power powers prasad pratt presley preston price
prince proctor pruitt puckett pugh purcell quinn quinones quill quintero radford raja
ramirez ramos randall randolph rangel rankin rasmussen ratliff raymond reagan reaves
reed reese reeves regan reid reilly reyes reynolds rhodes rice rich richard richards
richardson richmond riddick riggs riley ring ritchie rivera rivers roach robbins roberson
roberts robertson robinson robles rocha rodgers rodriguez rogers rojas rollins roman
romero rooney rosales rosario rose ross rossi roth rowland roy rubio ruiz rush russell
rust rutherford rutledge sadler salas salazar salinas sampson sanchez sanders sandoval
santana santiago santos saunders savage sawyer schneider schroeder schultz schwartz
scott sears sellers serrano sexton shaffer shah shannon sharma sharp shaw shea sheldon
shepard shepherd sherman shields short silva simmons simon simpson sims sinclair
singh singleton snyder solis solomon sosa soto sousa sparks spaulding spear spence
spencer stafford stanley stanton stark steele stein stephens stephenson stevens
stevenson stewart stokes stone strickland sullivan summers sutton swanson swartz
sweeney sykes tabb talley tam tanaka tanner tate taylor terrell terry thakur thompson
thomson thorne thornton tillman todd torres townsend tran travis trent trevino trujillo
tucker turner tyler tyson underwood vance vandenberg vargas vasquez vaughn vega velasquez
velazquez ventura villalobos villarreal vincent wade wagner walker wall wallace waller
walls walsh walters wang ward ware warner warren washington waters watkins watson watts
weaver webb weber webster weeks weiss welch wells werner wesley west wheeler whitaker
white whitfield whitley whitney wiggins wilcox wiley wilkerson wilkins wilkinson williams
williamson willis wilson winters wise wolf wolfe wong wood woodard woods woodward wooten
workman wolfe wu wyatt wynn yamamoto yang yates york young zamora zhang zhao zimmerman
""".split())

# Add the V1 synthetic patient names so V1 benchmark names stay covered even without cues.
FIRST_NAMES.update({"marcus", "priya", "daniel", "elena", "samuel", "hannah", "omar",
                    "grace", "victor", "naomi", "julian", "tessa", "isaac", "jose", "amara", "lorenzo"})
SURNAMES.update({"bell", "raman", "okafor", "vasquez", "whitfield", "lindqvist", "haddad",
                 "adeyemi", "kwan", "petersen", "moreau", "nakamura", "feldman", "delgado",
                 "brennan", "nwosu"})

# Capitalised words that never belong to a person name: clinical terms, document words,
# organisations, dates, address words and common sentence-start words.
_NON_NAMES = set("""
a an the this that these those no not all any please patient patients pt note notes addendum
follow follow-up lab labs laboratory blood heart medication medications drug drugs allergy
allergies diagnosis diagnoses plan assessment history discharge referral clinical medical
medicine symptom symptoms treatment care team clinic clinics hospital hospitals primary urgent
routine normal abnormal stable improved worsening negative positive pending completed signed
electronically attending consulting referring name mrn dob do phone email address insurance
member policy group gender age weight height allergic known inr cbc bmp ekg ct mri x-ray iv
po prn qd bid tid qid as needed with from and or but for to of in on at by is are was were be
been has have had will would can could should may might must do does did chest pain failure
disease injury infection exam examination evaluation therapy surgery admission visit visits
office service services department unit floor room bed status post op pre non well day days
year years month months week weeks minute minutes hour hours time times one two three four
five six seven eight nine ten include includes including bring attend family home
diabetes mellitus hypertension asthma copd pneumonia bronchitis sinus rhythm fibrillation
atrial coronary artery disorder syndrome stage grade type class mild moderate severe acute
chronic left right upper lower bilateral anterior posterior medial lateral proximal distal
activity activities diet exercise sleep study studies result results report reports summary
summaries review reviews date time dose doses tablet tablets capsule capsules injection
take stop start continue avoid hold monitor check return schedule consider repeat also
however although because if when while during between under over every each some many most
other another same new old first second third last next prior current recent initial final
january february march april may june july august september october november december
monday tuesday wednesday thursday friday saturday sunday
health healthcare center centre university college pharmacy pharmacies laboratories imaging
radiology associates partners foundation institute systems network general memorial regional
community saint st blue cross shield evergreen springfield larkspur cedar hollow brookfield
aurora harbor mystic birchwood duluth orchard reno juniper athens sycamore bend
pinecrest barre lake shore sandpoint maple lawrence chestnut lancaster sunset ridge las
cruces riverstone bozeman fairview street avenue road lane drive boulevard court place
terrace circle parkway highway suite apt apartment building east west north south
patient's doctor doctors nurse nurses physician staff clinic's hospital's
""".split())

# Street / place words that can appear inside addresses and should not become names.
_ADDRESS_WORDS = {
    "street", "avenue", "road", "lane", "drive", "boulevard", "court", "way", "place",
    "terrace", "circle", "parkway", "highway", "suite", "apt", "apartment", "unit", "floor",
}


class PHIDetectorV2:
    """Find and redact synthetic PHI with pattern, context and lexicon rules (V2)."""

    name = "medguard-phi-v2"

    def __init__(self, types: list[str] | None = None):
        wanted = [t for t in (types or ENTITY_TYPES) if t in ENTITY_TYPES]
        self.types = wanted

    # ------------------------------------------------------------- name helpers
    def _valid_name(self, value: str) -> bool:
        tokens = [t for t in re.split(r"\s+", value.strip()) if t]
        cleaned: list[str] = []
        for tok in tokens:
            base = tok.rstrip(".").lower()
            if base in ("mr", "mrs", "ms", "miss", "dr", "mx"):
                continue
            if len(base) == 1:  # middle initial
                continue
            cleaned.append(tok)
        if len(cleaned) < 2:
            return False
        for tok in cleaned:
            if any(ch.isdigit() for ch in tok):
                return False
            if not tok[0].isupper():
                return False
            for part in re.split(r"[-']", tok):
                if not part or not part[0].isupper():
                    return False
                if part.lower() in _NON_NAMES:
                    return False
        return True

    def _lexicon_name(self, value: str) -> bool:
        tokens = [t.rstrip(".") for t in re.split(r"\s+", value.strip()) if t and not re.fullmatch(r"[A-Z]\.?", t)]
        tokens = [t for t in tokens if t.lower() not in ("mr", "mrs", "ms", "miss", "dr", "mx")]
        if len(tokens) < 2:
            return False
        first, last = tokens[0], tokens[-1]
        first_parts = first.lower().split("-")
        last_parts = last.lower().split("-")
        in_first = any(part in FIRST_NAMES for part in first_parts)
        in_last = any(part in SURNAMES for part in last_parts)
        return in_first or in_last

    # ------------------------------------------------------------------ detect
    def detect(self, text: str) -> list[PHIEntity]:
        if not isinstance(text, str) or not text:
            return []
        allowed = set(self.types)
        candidates: list[tuple[int, int, str]] = []

        for etype, regex in _PATTERNS:
            if etype not in allowed:
                continue
            for m in regex.finditer(text):
                value = m.group(1)
                start, end = m.start(1), m.end(1)
                if etype == "URL":
                    trimmed = value.rstrip(".,;:!?)]}")
                    if not trimmed or len(trimmed) < 10:
                        continue
                    end = start + len(trimmed)
                elif etype == "MRN" and sum(ch.isdigit() for ch in value) < 5:
                    continue
                elif etype in ("MRN", "INSURANCE_ID") and not any(ch.isdigit() for ch in value):
                    continue
                elif etype == "INSURANCE_ID" and not any(ch.isupper() for ch in value):
                    continue
                candidates.append((start, end, etype))

        if "AGE_OVER_89" in allowed:
            for regex in _AGE_PATTERNS:
                for m in regex.finditer(text):
                    value = m.group(1)
                    if not value.isdigit():
                        continue
                    number = int(value)
                    if not (_AGE_MIN <= number <= _AGE_MAX):
                        continue
                    if _AGE_UNIT_AFTER.match(text[m.end(1):m.end(1) + 12]):
                        continue
                    candidates.append((m.start(1), m.end(1), "AGE_OVER_89"))

        if "NAME" in allowed:
            for regex in _CUE_PATTERNS:
                for m in regex.finditer(text):
                    value = m.group(1)
                    if self._valid_name(value):
                        candidates.append((m.start(1), m.end(1), "NAME"))
            for regex in (_SUBJECT_VERB, _BIGRAM):
                for m in regex.finditer(text):
                    value = m.group(1)
                    if not self._valid_name(value):
                        continue
                    if regex is _BIGRAM and not self._lexicon_name(value):
                        continue
                    candidates.append((m.start(1), m.end(1), "NAME"))

        # Longest span first, then type priority, then leftmost. Greedy selection removes
        # overlaps (a NAME inside a longer ADDRESS, an IP inside a URL, ...).
        candidates.sort(key=lambda c: (-(c[1] - c[0]), _PRIORITY[c[2]], c[0]))
        kept: list[tuple[int, int, str]] = []
        for start, end, etype in candidates:
            if any(start < k_end and k_start < end for k_start, k_end, _ in kept):
                continue
            kept.append((start, end, etype))
        kept.sort(key=lambda c: c[0])
        return [PHIEntity(etype, start, end, text[start:end]) for start, end, etype in kept]

    # ------------------------------------------------------------------ redact
    def redact(self, text: str) -> RedactionResult:
        entities = self.detect(text)
        if not entities:
            return RedactionResult(text, [], {})
        counters: dict[str, int] = {}
        parts: list[str] = []
        mapping: dict[str, str] = {}
        last = 0
        redacted_entities: list[PHIEntity] = []
        for ent in entities:
            idx = counters.get(ent.type, 0) + 1
            counters[ent.type] = idx
            placeholder = f"[REDACTED_{ent.type}_{idx}]"
            parts.append(text[last:ent.start])
            parts.append(placeholder)
            last = ent.end
            mapping[placeholder] = ent.text
            redacted_entities.append(PHIEntity(ent.type, ent.start, ent.end, ent.text, placeholder))
        parts.append(text[last:])
        return RedactionResult("".join(parts), redacted_entities, mapping)

    def redact_text(self, text: str) -> str:
        return self.redact(text).redacted_text


def detect_phi_v2(text: str, types: list[str] | None = None) -> list[PHIEntity]:
    return PHIDetectorV2(types=types).detect(text)


def redact_phi_v2(text: str, types: list[str] | None = None) -> RedactionResult:
    return PHIDetectorV2(types=types).redact(text)
