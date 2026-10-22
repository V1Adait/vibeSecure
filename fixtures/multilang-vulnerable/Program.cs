using System.Data.SqlClient;

class Program
{
    static void Lookup(string name)
    {
        var conn = new SqlConnection("Server=.;Database=app;");
        var cmd = new SqlCommand("SELECT * FROM users WHERE name = '" + name + "'", conn);
        cmd.ExecuteReader();
    }
}
