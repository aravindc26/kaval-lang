#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Pos { pub line: usize, pub col: usize }

pub type Range = Option<(i64, i64)>;

#[derive(Clone, Debug, PartialEq)]
pub enum Ty {
    Int(Range), Money(Range), Text(Range), Email, Bool, DateTime, Date, Password,
    Secret(Box<Ty>), Enum(String), Id(String), Row(String), Shape(String),
    List(Box<Ty>), Opt(Box<Ty>), Ok, None, Err,
    /// A capitalised name that has not been looked up yet.
    Named(String),
}

#[derive(Clone, Debug)]
pub struct Expr { pub k: E, pub pos: Pos }

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Op { Or, And, Eq, Ne, Lt, Le, Gt, Ge, Add, Sub, Mul, Div, Mod }

pub type Fields = Vec<(String, Expr, Pos)>;

#[derive(Clone, Debug)]
pub enum E {
    Int(i64), Str(String), Bool(bool), None, OkVal, Caller,
    Var(String),
    /// `.field`: a field of the row being searched
    Dot(String),
    Field(Box<Expr>, String),
    Bin(Op, Box<Expr>, Box<Expr>),
    Not(Box<Expr>), Neg(Box<Expr>),
    Call(String, Vec<Expr>),
    Exists(String, Box<Expr>),
    FindId(String, Box<Expr>),
    FindWhere(String, Box<Expr>),
    All { table: String, cond: Option<Box<Expr>>, order: Option<(String, bool)>, limit: Option<Box<Expr>>, page: Option<Box<Expr>> },
    Count(String, Option<Box<Expr>>),
    Sum(String, String, Option<Box<Expr>>),
    Insert(String, Fields),
    Update(String, Fields),
    Shape(String, Fields),
    ElseFail(Box<Expr>, i64, String),
    ElseVal(Box<Expr>, Box<Expr>),
    List(Vec<Expr>),
    /// `call post /notes (title)`: the browser asks the app for something
    Ask(String, String, Fields),
}

#[derive(Clone, Debug)]
pub struct Stmt { pub k: S, pub pos: Pos }
#[derive(Clone, Debug)]
pub enum S {
    Let(String, Expr), If(Expr, Vec<Stmt>, Vec<Stmt>),
    Require(Expr, i64, String), Fail(i64, String), Return(Expr),
    Delete(String), Log(String, Vec<Expr>), Do(Expr),
    // pages only
    Title(Vec<Expr>), Heading(Vec<Expr>), Text(Vec<Expr>), Box(&'static str, Vec<Stmt>),
    Link(Vec<Expr>, Goto), For(String, Expr, Vec<Stmt>, Vec<Stmt>),
    Styled(Vec<(String, Option<Expr>)>, Box<Stmt>),
    Show(String, Fields, Vec<(String, Option<String>, Vec<Stmt>)>, Pos),
    // inside components only
    State(String, Option<Ty>, Expr), OnStart(Vec<Stmt>), Every(i64, Vec<Stmt>),
    Button(Vec<Expr>, Vec<Stmt>), Input(Item, Vec<Stmt>),
    // what happens on a click
    Set(String, Expr), Call(Option<String>, Expr, Option<Vec<Stmt>>), Go(String, Fields), Send(String, Option<Expr>),
    Form { kind: String, path: String, items: Vec<Item>, button: Option<String>, then: Option<String> },
}

#[derive(Clone, Debug)]
pub enum Goto { Page(String, Fields), Web(String) }
/// One line inside a form: a fixed value, or a question with an optional label, starting value or list.
#[derive(Clone, Debug)]
pub struct Item { pub name: String, pub fixed: Option<Expr>, pub label: Option<String>, pub start: Option<Expr>, pub pick: Option<(Expr, String)>, pub pos: Pos }

#[derive(Clone, Debug)]
pub struct Field { pub name: String, pub ty: Ty, pub unique: bool, /// "Ravi" and "ravi" count as the same
    pub any_case: bool, pub default: Option<Expr>, pub pos: Pos }

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Act { Read, Create, Update, Delete }
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Who { Rule, Public, SignedIn }

#[derive(Clone, Debug)]
pub struct Allow { pub act: Act, pub fields: Vec<String>, pub who: Who, /// The one endpoint this rule works in, like "post /orders".
    pub only: Option<String>, pub cond: Option<Expr>, pub pos: Pos, pub src: String }

#[derive(Clone, Debug)]
pub struct Table { pub name: String, pub fields: Vec<Field>, pub allows: Vec<Allow>, pub uniques: Vec<Vec<String>>, pub promises: Vec<Promise>, pub pos: Pos }

/// Something that is true for every row of a table, always.
#[derive(Clone, Debug)]
pub struct Promise { pub k: Keep, pub pos: Pos, pub src: String }
#[derive(Clone, Debug)]
pub enum Keep { Always(Expr), /// This field only moves to the next value in the list.
    Goes(String, Vec<String>), /// Once this is true, the row never changes again.
    Locked(Expr) }

#[derive(Clone, Debug)]
pub struct Auth {
    pub table: String, pub signup: Option<Vec<String>>, pub session_secs: Option<i64>,
    pub attempts: Option<(i64, i64)>, pub pw_min: Option<i64>, pub email_from: Option<String>, pub link_secs: Option<i64>, pub two_step: bool, pub pos: Pos,
}

#[derive(Clone, Debug)]
pub struct Param { pub name: String, pub ty: Ty, pub pos: Pos }
#[derive(Clone, Debug)]
pub struct Route { pub at_most: Option<(i64, i64)>, pub public: bool, pub method: String, pub path: String, pub params: Vec<Param>, pub ret: Ty, pub body: Vec<Stmt>, pub pos: Pos }
#[derive(Clone, Debug)]
pub struct Func { pub name: String, pub params: Vec<Param>, pub ret: Ty, pub body: Vec<Stmt>, pub pos: Pos }

#[derive(Clone, Debug)]
pub struct Component { pub name: String, pub params: Vec<Param>, pub sends: Vec<(String, Option<Ty>)>, pub body: Vec<Stmt>, pub pos: Pos }
/// `raw` is checked line by line before any of it is used.
#[derive(Clone, Debug)]
pub struct Style { pub name: String, pub motion: bool, pub raw: String, pub pos: Pos }

#[derive(Default, Debug)]
pub struct Program {
    pub components: Vec<Component>, pub styles: Vec<Style>,
    pub name: Option<String>, pub rate: Option<(i64, i64)>, pub timeout: Option<i64>, pub auth: Option<Auth>,
    pub enums: Vec<(String, Vec<String>, Pos)>, pub shapes: Vec<(String, Vec<Param>, Pos)>,
    pub tables: Vec<Table>, pub routes: Vec<Route>, pub menu: Vec<Stmt>, pub accent: Option<String>, pub alerts: Option<String>, pub funcs: Vec<Func>,
}

#[derive(Clone, Debug)]
pub struct Diag { pub code: &'static str, pub owasp: &'static str, pub pos: Pos, pub msg: String, pub help: String }
