require("dotenv").config();
const express = require("express");
const z = require("zod");
const bcrypt = require("bcrypt");
const mongoose = require("mongoose");
const jwt = require("jsonwebtoken");
const { UserModel } = require("./models/User");

const app = express();
const port = process.env.PORT || 3000;

/*
 * Here connect() from mongoose takes mongodb url, which then connects to the db using the url
 * it returns a promise.
 * here i'm getting the url from .env 
 * 
 */
mongoose
  .connect(process.env.MONGODB_URL)
  .then(() => {
    console.log("Connected to ");
  })
  .catch((err) => {
    console.log("MongoDB connection error: ", err);
  });


/**
 * express.json() middleware lets us parse body with json data
 * we used it with .use(), so every endpoint under it will be able to use the middleware
 */
app.use(express.json());



// this is the endpoint for signup: 

app.post("/signup", async (req, res) => {
  // zod schema
  const bodySchema = z.object({
    fullName: z.string().min(4).max(20),
    email: z.string().email(),
    password: z.string().min(8).max(20),
  });
  /*
   * safeParse() of zod called using the schema takes the body and parses according to the schema
   *      safeParse() returns an object with success as property (it is true when it is parsed safely
   *      and if it is true then object containes parsed data as well, if success property is false then
   *      object containes error information)
   */
  const parsedData = bodySchema.safeParse(req.body);
  // response for incorrect format
  // if block : if the object's success property is false then respond with incorrect format and provide err info
  if (!parsedData.success) {
    res.json({
      message: "Incorrect format",
      error: parsedData.error.errors,
    });
    return;
  }

  // destructuring data from the object's object data (contains parsed data) returned by safeParse()
  const { fullName, email, password } = parsedData.data;

  /**
   * Hashing password is a security practice, it is done to prevent the attackers from accessing users accounts with
   * the leaked password. That means hashed password is not the actual password, even if the db leaks, attackers 
   * with the hashed passwords will have a tough time to find out the real password
   */
  try {
    // hash function takes plain text and converts it into a fixed length string 
    // hash() returns a hashed password with adding salt and it will be stored in hassedPassword variable
    const hassedPassword = await bcrypt.hash(password, 10);
    // now with the hassed password and parsed data, using create() of records data according to the schema in the db 
    await UserModel.create({
      fullName: fullName,
      email: email,
      password: hassedPassword,
    });
    // after recording successfully it responds with the message below
    res.json({
      message: "You have signed Up!",
    });
  } catch (e) {
    // if user provided exisiting data it responds with this 
    res.status(400).json({
      message: "User already exists.",
    });
  }
});



// this is an endpoint for signin 
app.post("/signin", async (req, res) => {

  // from the request body email and password is taken and stored in the respective variables  
  const email = req.body.email;
  const password = req.body.password;

    // using the email, this will do a db call to find out if there is this email persisting on the db 
  const user = await UserModel.findOne({
    email: email,
  });

  // if there is no user with the email provided then the controller will execute the if block code
  if (!user) {
    res.status(400).json({
      message: "User not found in our database",
    });
    return;
  }
  // this code will run after there is email on the db 
  // bcrypt compare() will take the user provided password and it will compare it with stored hassed password 
  const passwordMatch = await bcrypt.compare(password, user.password);

  // if the password provided did not match with the stored one, then this if block gets executed. 

  if (!passwordMatch) {
    res.status(400).json({
      message: "Invalid credentials",
    });
    return;
  }
  // if there is a match then we have provide a token to the user 
  // using the token user can hit other routes authenticatedly  (everytime the user hits a route he doesn't have to sign in, he should just
  // provide token)
  // we are creating (signing) the token using the user's _id (its a mongodb related type) and with JWT secret
  const token = jwt.sign({ id: user._id.toString() }, process.env.JWT_SECRET,{expiresIn:"1h"});
  res.json({
    token,
  });
});

app.listen(port, () => {
  console.log(`Listening port ${port}`);
});
